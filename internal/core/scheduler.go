package core

import (
	"fmt"
	"math/rand"
	"sync"
	"time"

	"clawdaddy/internal/store"
)

// Scheduler 自动签到调度器。
//   - daily 模式：每天北京时间 DailyAt + 随机抖动执行一轮（跳过当日已领）
//   - interval 模式：每 IntervalMin + 抖动分钟轮询一轮（跳过当日已领）
//
// 重启后按设置重算下次时间；运行中改设置可 Resync。
type Scheduler struct {
	svc *Service

	mu      sync.Mutex
	started bool
	stop    chan struct{}
	stopped chan struct{}
	nextRun time.Time
	timer   *time.Timer
	rand    *rand.Rand
}

func NewScheduler(svc *Service) *Scheduler {
	return &Scheduler{
		svc:     svc,
		stop:    make(chan struct{}),
		stopped: make(chan struct{}),
		rand:    rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// Start 启动调度（幂等）。
func (sc *Scheduler) Start() {
	sc.mu.Lock()
	if sc.started {
		sc.mu.Unlock()
		return
	}
	sc.started = true
	sc.mu.Unlock()
	go sc.loop()
	sc.Resync()
	sc.catchUpIfNeeded()
}

// catchUpIfNeeded daily 模式补签轮：启动时刻已过当日计划时间且尚有账号未领 →
// 约 25s 后先跑一轮，避免白天才开程序导致当天积分漏领（对齐 CreditDaddy 引导轮思路）。
func (sc *Scheduler) catchUpIfNeeded() {
	cfg := sc.svc.Store.GetSettings()
	if !cfg.AutoCheckin || cfg.Mode != "daily" {
		return
	}
	zone := storeCST()
	now := time.Now().In(zone)
	at := parseHHMM(cfg.DailyAt, zone)
	if at.IsZero() {
		return
	}
	target := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, zone)
	if !now.After(target.Add(time.Duration(cfg.JitterMinutes) * time.Minute)) {
		return // 今天的计划时间还没到
	}
	day := now.Format("2006-01-02")
	st := sc.svc.Store.GetState()
	for _, a := range sc.svc.Store.GetAccounts() {
		if !a.Enabled {
			continue
		}
		if st.ClaimsByDay[a.ID] == day || a.LastCheckinDay == day {
			continue
		}
		sc.svc.Log("info", "SCHED", "启动补签轮：今日计划时刻已过且有账号未领取")
		time.AfterFunc(25*time.Second, func() {
			sc.svc.Submit(func() { sc.runTick() }) // 走串行队列，与 UI 任务互斥（防旁路双刷）
		})
		return
	}
}

// Stop 停止调度（未 Start 过也安全）。
func (sc *Scheduler) Stop() {
	sc.mu.Lock()
	started := sc.started
	if sc.timer != nil {
		sc.timer.Stop()
		sc.timer = nil
	}
	sc.mu.Unlock()
	select {
	case <-sc.stop:
	default:
		close(sc.stop)
	}
	if started {
		<-sc.stopped
	}
}

// NextRun 下次执行时间（供 UI 展示）。
func (sc *Scheduler) NextRun() time.Time {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.nextRun
}

func (sc *Scheduler) loop() {
	defer close(sc.stopped)
	for {
		select {
		case <-sc.stop:
			return
		default:
		}
		sc.mu.Lock()
		if sc.timer == nil {
			sc.mu.Unlock()
			time.Sleep(500 * time.Millisecond)
			continue
		}
		ch := sc.timer.C
		sc.mu.Unlock()
		select {
		case <-sc.stop:
			return
		case <-ch:
			sc.mu.Lock()
			sc.timer = nil
			sc.mu.Unlock()
			sc.svc.Submit(func() { sc.runTick() }) // 走串行队列（修复调度器旁路并发双刷）
			sc.Resync()                            // 计算下一轮
		}
	}
}

// Resync 按当前设置重排下次执行。
func (sc *Scheduler) Resync() {
	cfg := sc.svc.Store.GetSettings()
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.timer != nil {
		sc.timer.Stop()
		sc.timer = nil
	}
	if !cfg.AutoCheckin {
		sc.nextRun = time.Time{}
		sc.svc.Store.WithState(func(st *store.State) { st.NextTickAt = "" })
		sc.svc.Log("info", "SCHED", "自动签到已关闭")
		return
	}
	delay := sc.computeDelay(cfg)
	sc.nextRun = time.Now().Add(delay)
	sc.svc.Store.WithState(func(st *store.State) {
		st.NextTickAt = sc.nextRun.Format(time.RFC3339)
	})
	sc.timer = time.AfterFunc(delay, func() {})
	sc.svc.Log("info", "SCHED", fmt.Sprintf("自动签到已排程：%s（%d 分钟后）",
		sc.nextRun.In(storeCST()).Format("01-02 15:04:05"), int(delay.Minutes())))
	sc.svc.Emit("settings", cfg)
}

// computeDelay 距下次执行的时长。
func (sc *Scheduler) computeDelay(cfg store.Settings) time.Duration {
	jitter := time.Duration(sc.rand.Intn(maxInt(cfg.JitterMinutes, 0)+1)) * time.Minute
	if cfg.Mode == "interval" {
		base := maxInt(cfg.IntervalMin, 15)
		return time.Duration(base)*time.Minute + jitter
	}
	// daily：今天 DailyAt(+jitter) 若已过 → 明天
	zone := storeCST()
	now := time.Now().In(zone)
	at := parseHHMM(cfg.DailyAt, zone)
	if at.IsZero() {
		at = now // 设置非法：立即执行一轮
	}
	target := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, zone).Add(jitter)
	if !target.After(now) {
		target = target.Add(24 * time.Hour)
	}
	return target.Sub(now)
}

func (sc *Scheduler) runTick() {
	cfg := sc.svc.Store.GetSettings()
	if !cfg.AutoCheckin {
		return
	}
	sc.svc.Log("info", "SCHED", "自动签到轮开始")
	outs := sc.svc.CheckinAll(false, true)
	ok, already, fail, relogin := 0, 0, 0, 0
	for _, o := range outs {
		switch o.Status {
		case "ok":
			ok++
		case "already", "skipped", "no_card":
			already++
		case "needs_relogin":
			relogin++
		case "failed", "token_expired":
			fail++
		}
	}
	sc.svc.Log("info", "SCHED", fmt.Sprintf("自动签到轮结束：成功 %d、已领/跳过 %d、失败 %d、需重登 %d", ok, already, fail, relogin))
}

func parseHHMM(s string, loc *time.Location) time.Time {
	var h, m int
	if _, err := fmt.Sscanf(s, "%02d:%02d", &h, &m); err != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return time.Time{}
	}
	return time.Date(2000, 1, 1, h, m, 0, 0, loc)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func storeCST() *time.Location { return time.FixedZone("CST", 8*3600) }

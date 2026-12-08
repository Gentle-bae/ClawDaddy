package localscan

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ─── 汇总扫描 ───

// Target localStorage 里关注的 key 名。
var targetKeys = []string{
	"autoglm/token",
	"autoglm/refreshToken",
	"autoglm/deviceId",
}

// Hit 一次命中的登录态（value 已清洗）。
type Hit struct {
	Token        string `json:"token"`         // access token（裸值）
	RefreshToken string `json:"refresh_token"` // 同 origin 的 refresh（若同文件命中）
	DeviceID     string `json:"device_id"`
	Origin       string `json:"origin"`  // autoglm.zhipuai.cn 等
	Browser      string `json:"browser"` // Chrome / Edge / ...
	Profile      string `json:"profile"` // Default / Profile 1 / ...
	Detail       string `json:"detail"`  // 来源文件名（报告用）
}

// ScanReport 扫描汇总（不含凭据值）。
type ScanReport struct {
	ProfilesScanned []string `json:"profiles_scanned"`
	FilesCopied     int      `json:"files_copied"`
	FilesSkipped    int      `json:"files_skipped"` // 被独占锁/读取失败的文件数
	Hits            int      `json:"hits"`
	Notes           []string `json:"notes"`
}

// Collect 扫描所有已知浏览器的 localStorage，返回去重后的命中。
// up 参数未用（localStorage 不经 DPAPI）；opts 可选限定浏览器。
func Collect(onlyBrowserIDs []string) ([]Hit, *ScanReport) {
	rep := &ScanReport{}
	var hits []Hit
	seen := map[string]bool{}

	for _, b := range knownBrowsers {
		if len(onlyBrowserIDs) > 0 && !contains(onlyBrowserIDs, b.ID) {
			continue
		}
		root := userDataRoot(b)
		if root == "" {
			continue
		}
		profiles := listProfiles(root)
		if len(profiles) == 0 {
			continue
		}
		for _, prof := range profiles {
			ldbDir := localStorageDir(root, prof)
			if st, err := os.Stat(ldbDir); err != nil || !st.IsDir() {
				continue
			}
			rep.ProfilesScanned = append(rep.ProfilesScanned, b.Name+" · "+prof)
			found := scanLeveldbDir(ldbDir, rep)
			for _, h := range found {
				h.Browser = b.Name
				h.Profile = prof
				if h.Token != "" && !seen[h.Token] {
					seen[h.Token] = true
					hits = append(hits, h)
					rep.Hits++
				}
			}
		}
	}
	if len(rep.ProfilesScanned) == 0 {
		rep.Notes = append(rep.Notes, "本机未找到任何 Chromium 系浏览器的 localStorage（Chrome/Edge 等均未安装或无 profile）")
	}
	return hits, rep
}

// CollectDir 扫描指定的 leveldb 目录（用户自选浏览器 profile / 目录导入）。
func CollectDir(ldbDir string) ([]Hit, *ScanReport) {
	rep := &ScanReport{}
	rep.ProfilesScanned = append(rep.ProfilesScanned, ldbDir)
	var hits []Hit
	seen := map[string]bool{}
	for _, h := range scanLeveldbDir(ldbDir, rep) {
		if h.Token == "" || seen[h.Token] {
			continue
		}
		seen[h.Token] = true
		h.Browser = "自选"
		h.Profile = filepath.Base(filepath.Dir(ldbDir))
		hits = append(hits, h)
		rep.Hits++
	}
	if len(hits) == 0 {
		rep.Notes = append(rep.Notes, "该目录未发现 AutoClaw 网页端登录态（需要 profile 下的 Local Storage/leveldb 目录）")
	}
	return hits, rep
}

// scanLeveldbDir 把 leveldb 目录复制到临时目录再解析（绕开运行时文件锁），返回该 profile 的命中。
func scanLeveldbDir(ldbDir string, rep *ScanReport) []Hit {
	tmp, err := os.MkdirTemp("", "clawdaddy-ldb-*")
	if err != nil {
		rep.Notes = append(rep.Notes, "临时目录创建失败："+err.Error())
		return nil
	}
	defer os.RemoveAll(tmp)
	n := copyDirBestEffort(ldbDir, tmp)
	rep.FilesCopied += n
	if n == 0 {
		rep.FilesSkipped++
		return nil
	}
	return parseCopiedDir(tmp, rep)
}

// parseCopiedDir 解析复制后的 leveldb 目录。
func parseCopiedDir(dir string, rep *ScanReport) []Hit {
	var hits []Hit
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names) // 稳定顺序：.log 优先于 .ldb（更新）
	sort.Slice(names, func(i, j int) bool {
		return filePriority(names[i]) < filePriority(names[j])
	})
	for _, name := range names {
		path := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".log") {
			data, err := os.ReadFile(path)
			if err != nil {
				rep.FilesSkipped++
				continue
			}
			for _, h := range parseLogHits(data, name) {
				hits = append(hits, h)
			}
			continue
		}
		if strings.HasSuffix(name, ".ldb") {
			data, err := os.ReadFile(path)
			if err != nil {
				rep.FilesSkipped++
				continue
			}
			for _, tok := range ldbExtract(data, targetKeys) {
				hits = append(hits, Hit{Token: tok, Origin: guessOrigin(""), Detail: name})
			}
		}
	}
	return mergeHitsByToken(hits)
}

// filePriority .log（当前写入的 WAL，最新数据）排 .ldb 前面。
func filePriority(name string) int {
	if strings.HasSuffix(name, ".log") {
		return 0
	}
	if strings.HasSuffix(name, ".ldb") {
		return 1
	}
	return 2
}

// parseLogHits 从 WAL 记录里找 AutoClaw localStorage key。
func parseLogHits(data []byte, file string) []Hit {
	var hits []Hit
	for _, rec := range parseLog(data) {
		ukey := stripInternalKeyTrailer(rec.Key)
		if len(ukey) == 0 {
			continue
		}
		low := strings.ToLower(string(ukey))
		if !strings.Contains(low, "autoglm") {
			continue
		}
		origin := guessOrigin(string(ukey))
		for _, kn := range targetKeys {
			if !strings.Contains(low, strings.ToLower(kn)) {
				continue
			}
			val := cleanValue(string(rec.Value))
			switch {
			case strings.Contains(kn, "deviceId"):
				hits = append(hits, Hit{DeviceID: val, Origin: origin, Detail: file})
			case strings.Contains(kn, "refresh"):
				hits = append(hits, Hit{RefreshToken: val, Origin: origin, Detail: file})
			default:
				hits = append(hits, Hit{Token: val, Origin: origin, Detail: file})
			}
			break
		}
	}
	return hits
}

// mergeHitsByToken 把 refresh/device 归并到同 token 命中上，去除空值。
func mergeHitsByToken(in []Hit) []Hit {
	var out []Hit
	seen := map[string]int{}
	for _, h := range in {
		if h.Token != "" {
			if i, ok := seen[h.Token]; ok {
				if h.RefreshToken != "" && out[i].RefreshToken == "" {
					out[i].RefreshToken = h.RefreshToken
				}
				if h.DeviceID != "" && out[i].DeviceID == "" {
					out[i].DeviceID = h.DeviceID
				}
				continue
			}
			seen[h.Token] = len(out)
			out = append(out, h)
			continue
		}
		// 无 token 的附带命中：若已有命中则补充，否则丢弃（没有 access 的 refresh 无法独立验证）
		if len(out) > 0 {
			i := len(out) - 1
			if h.RefreshToken != "" && out[i].RefreshToken == "" {
				out[i].RefreshToken = h.RefreshToken
			}
			if h.DeviceID != "" && out[i].DeviceID == "" {
				out[i].DeviceID = h.DeviceID
			}
		}
	}
	return out
}

// guessOrigin 从 user key 里猜 origin。
func guessOrigin(ukey string) string {
	for _, mark := range []string{"autoglm.zhipuai.cn", "autoglm.z.ai", "autoglm.ai"} {
		if strings.Contains(ukey, mark) {
			return mark
		}
	}
	if strings.Contains(ukey, "autoglm") {
		return "autoglm"
	}
	return ""
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// cleanValue 清洗 localStorage 值：去引号/空白/Bearer 前缀。
func cleanValue(v string) string {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(v), "\"'"))
	for {
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "bearer ") {
			s = strings.TrimSpace(s[7:])
			continue
		}
		break
	}
	return s
}

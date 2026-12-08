package core

// ─── 账号导入导出（CreditDaddy transfer 模块移植） ───
//
// 口径：凭据导出 = 密码加密的 JSON（AES-256-GCM，密钥 PBKDF2-HMAC-SHA256 派生），
// token 永不明文落文件。兼容自家的 "CLAWDADDY-EXPORT-V1" 格式。
// PBKDF2 自实现（不引第三方依赖；RFC 2898 标准）。

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"clawdaddy/internal/api"
	"clawdaddy/internal/store"
)

const exportMagic = "CLAWDADDY-EXPORT-V1:"
const pbkdf2Iters = 60000

// pbkdf2Key RFC 2898 PBKDF2-HMAC-SHA256。
func pbkdf2Key(password, salt []byte, iter, keyLen int) []byte {
	h := sha256.New
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var out []byte
	buf := make([]byte, 4)
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(h, password)
		binary.BigEndian.PutUint32(buf, uint32(block))
		mac.Write(salt)
		mac.Write(buf)
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// exportedAccount 导出文件里的一条账号（V2：全产品线字段；凭据在密文里）。
// V2 新增：Provider/Cookie/Nickname/Phone/Email/ExpiresAt/Meta/DeviceID 等字段，
// 保证 16 条产品线跨机迁移不丢信息。V1 文件仍可导入（provider 缺省 = autoclaw）。
type exportedAccount struct {
	Name         string         `json:"name"`
	UID          string         `json:"uid,omitempty"`
	Provider     string         `json:"provider,omitempty"` // V2；空 = autoclaw
	Token        string         `json:"token"`              // 加密串原样（store SecretBox 的输出）
	RefreshToken string         `json:"refresh_token,omitempty"`
	Cookie       string         `json:"cookie,omitempty"` // V2（cookie 会话线）
	DeviceID     string         `json:"device_id,omitempty"`
	Host         string         `json:"host,omitempty"`
	Accel        string         `json:"accel,omitempty"`
	Region       string         `json:"region,omitempty"`
	Source       string         `json:"source,omitempty"`
	Note         string         `json:"note,omitempty"`
	Nickname     string         `json:"nickname,omitempty"` // V2
	Phone        string         `json:"phone,omitempty"`    // V2（掩码）
	Email        string         `json:"email,omitempty"`    // V2
	ExpiresAt    string         `json:"expires_at,omitempty"`
	Meta         map[string]any `json:"meta,omitempty"` // V2（非敏感辅助信息）
}

type exportEnvelope struct {
	Version int    `json:"version"`
	Salt    string `json:"salt"` // base64
	Nonce   string `json:"nonce"`
	Data    string `json:"data"` // base64(AES-GCM(json(exportedAccount[])))
	Created string `json:"created_at"`
}

// ExportAccounts 导出全部账号（返回可直接保存的文本；passphrase 为空则报错）。
// V2：导出全部产品线字段（provider/cookie/meta），换机不丢产品线与辅助信息。
func (s *Service) ExportAccounts(passphrase string) (string, error) {
	if len(passphrase) < 4 {
		return "", errors.New("导出密码至少 4 位（导出文件包含全部凭据，必须加密）")
	}
	var items []exportedAccount
	for _, a := range s.Store.GetAccounts() {
		tok, err := store.OpenText(s.Store.Box(), a.Token)
		if err != nil {
			continue
		}
		ref, _ := store.OpenText(s.Store.Box(), a.RefreshToken)
		cookie, _ := store.OpenText(s.Store.Box(), a.Cookie)
		items = append(items, exportedAccount{
			Name: a.Name, UID: a.UID, Provider: a.ProviderID(),
			Token: tok, RefreshToken: ref, Cookie: cookie,
			DeviceID: a.DeviceID, Host: a.Host, Accel: a.Accel,
			Region: a.Region, Source: a.Source, Note: a.Note,
			Nickname: a.Nickname, Phone: a.Phone, Email: a.Email,
			ExpiresAt: a.ExpiresAt, Meta: a.Meta,
		})
	}
	if len(items) == 0 {
		return "", errors.New("没有可导出的账号")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := pbkdf2Key([]byte(passphrase), salt, pbkdf2Iters, 32)
	plain, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plain, nil)
	env := exportEnvelope{
		Version: 1,
		Salt:    base64.StdEncoding.EncodeToString(salt),
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Data:    base64.StdEncoding.EncodeToString(ct),
		Created: store.NowISO(),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	s.Log("info", "TRANSFER", fmt.Sprintf("已导出 %d 个账号（密码加密）", len(items)))
	return exportMagic + base64.StdEncoding.EncodeToString(raw), nil
}

// ImportAccounts 从导出文本恢复账号（V2：按产品线分发验证；AutoClaw 走网络探测，
// 其他线本地自证或后台验证；失效账号以停用状态保留凭据）。
func (s *Service) ImportAccounts(payload, passphrase string) (int, []string, error) {
	payload = strings.TrimSpace(payload)
	if !strings.HasPrefix(payload, exportMagic) {
		return 0, nil, errors.New("不是 ClawDaddy 导出文件（缺格式头）")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(payload, exportMagic))
	if err != nil {
		return 0, nil, fmt.Errorf("导出文件解析失败：%v", err)
	}
	var env exportEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, nil, fmt.Errorf("导出文件结构不认识：%v", err)
	}
	salt, _ := base64.StdEncoding.DecodeString(env.Salt)
	nonce, _ := base64.StdEncoding.DecodeString(env.Nonce)
	ct, _ := base64.StdEncoding.DecodeString(env.Data)
	key := pbkdf2Key([]byte(passphrase), salt, pbkdf2Iters, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return 0, nil, errors.New("解密失败：导出密码错误或文件已损坏")
	}
	var items []exportedAccount
	if err := json.Unmarshal(plain, &items); err != nil {
		return 0, nil, fmt.Errorf("账号列表解析失败：%v", err)
	}
	var names []string
	imported := 0
	for _, it := range items {
		if it.Provider == "zcode" {
			// §13：ZCode 产品线已整条移除，旧备份里的 zcode 账号不再恢复
			//（数据可从迁移备份 zcode-accounts-backup-*.json 找回）
			s.Log("info", "TRANSFER", "备份中的 ZCode 账号已跳过（产品线已下线）："+firstNonEmptyStr(it.Name, it.UID))
			continue
		}
		name, err := s.importOneExported(it)
		if err != nil {
			if it.Token != "" || it.Cookie != "" {
				// 凭据完整但验证失败：以停用状态入库（保留待手动刷新）
				id := api.NewUUID()
				_ = s.Store.PutAccount(store.Account{
					ID: id, Name: firstNonEmptyStr(it.Name, "导入账号"),
					Provider: it.Provider, Token: mustSeal(s, it.Token),
					RefreshToken: mustSeal(s, it.RefreshToken), Cookie: mustSeal(s, it.Cookie),
					UID: it.UID, Host: it.Host, Accel: it.Accel, DeviceID: it.DeviceID,
					Region: it.Region, Source: "import", Enabled: false,
					Nickname: it.Nickname, Phone: it.Phone, Email: it.Email,
					ExpiresAt: it.ExpiresAt, Meta: it.Meta,
					CreatedAt: store.NowISO(), Note: orNote(it.Note, "导入时验证失败，已停用"),
				})
				names = append(names, it.Name+"（已停用：验证失败）")
				imported++
			}
			continue
		}
		names = append(names, name)
		imported++
	}
	s.emitAccounts()
	s.Log("info", "TRANSFER", fmt.Sprintf("导入完成：%d 个账号", imported))
	return imported, names, nil
}

// importOneExported 单条导出账号的按线恢复。
func (s *Service) importOneExported(it exportedAccount) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	provider := it.Provider
	if provider == "" {
		provider = store.ProviderAutoClaw
	}
	switch provider {
	case store.ProviderAutoClaw:
		return s.VerifyAndStore(ctx, it.Token, it.RefreshToken, it.DeviceID, "import")
	case store.ProviderWorkBuddy, store.ProviderWorkBuddyIntl, store.ProviderMiniMax,
		store.ProviderQoder, store.ProviderQoderCN, store.ProviderMirasim,
		store.ProviderCatpaw, store.ProviderLoomy, store.ProviderRiver:
		// 本地自证：直接入库（凭据完整、来源可信），后台验证刷新
		name := firstNonEmptyStr(it.Name, store.ProviderLabel(provider)+" "+shortUID(it.UID))
		uid := it.UID
		if uid == "" {
			uid = fmt.Sprintf("imp-%x", sha256Short(it.Token))
		}
		if existing, ok := s.Store.FindAccountByProviderUID(provider, uid); ok {
			_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
				for i := range list {
					if list[i].ID == existing.ID {
						list[i].Token = mustSeal(s, it.Token)
						list[i].RefreshToken = mustSeal(s, it.RefreshToken)
						list[i].Meta = it.Meta
					}
				}
				return list
			})
			return existing.Name, nil
		}
		a := store.Account{
			ID: api.NewUUID(), Name: name, Provider: provider,
			Token: mustSeal(s, it.Token), RefreshToken: mustSeal(s, it.RefreshToken),
			UID: uid, DeviceID: it.DeviceID, Region: it.Region,
			Nickname: it.Nickname, Phone: it.Phone, Email: it.Email,
			ExpiresAt: it.ExpiresAt, Meta: it.Meta,
			Source: "import", Enabled: true, CreatedAt: store.NowISO(), Note: it.Note,
		}
		if err := s.Store.PutAccount(a); err != nil {
			return "", err
		}
		s.Submit(func() { _ = s.refreshProvider(a) })
		return name, nil
	case store.ProviderDoubao, store.ProviderModelScope, store.ProviderLongCat,
		store.ProviderXiaomiMimo, store.ProviderTokenHarbor:
		// cookie 会话线：验证 cookie 后入库
		cookie := it.Cookie
		if cookie == "" {
			return "", errors.New("导出记录缺 cookie")
		}
		uid, vname, email, err := VerifyCookieLine(ctx, provider, cookie)
		if err != nil {
			return "", err
		}
		name := firstNonEmptyStr(it.Name, vname, store.ProviderLabel(provider)+" "+shortUID(uid))
		if uid == "" {
			uid = fmt.Sprintf("imp-%x", sha256Short(cookie))
		}
		if existing, ok := s.Store.FindAccountByProviderUID(provider, uid); ok {
			_ = s.Store.WithAccounts(func(list []store.Account) []store.Account {
				for i := range list {
					if list[i].ID == existing.ID {
						list[i].Cookie = mustSeal(s, cookie)
					}
				}
				return list
			})
			return existing.Name, nil
		}
		a := store.Account{
			ID: api.NewUUID(), Name: name, Provider: provider,
			Cookie: mustSeal(s, cookie), UID: uid, Email: email,
			Nickname: it.Nickname, Meta: it.Meta,
			Source: "import", Enabled: true, CreatedAt: store.NowISO(), Note: it.Note,
		}
		if err := s.Store.PutAccount(a); err != nil {
			return "", err
		}
		s.Submit(func() { _ = s.refreshProvider(a) })
		return name, nil
	}
	return "", fmt.Errorf("不支持的产品线：%s", provider)
}

func orNote(note, def string) string {
	if strings.TrimSpace(note) != "" {
		return note
	}
	return def
}

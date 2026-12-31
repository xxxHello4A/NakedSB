package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// conditionKeyFixture 对应 testdata/singbox-1.14.10-condition-keys.json。
// 夹具由 src/tools/schema_sync.py 离线生成与校验（不联网），钉住 sing-box 1.14.10 的
// option.RawDefaultRule（routeConditionKeys）与 option.RawDefaultDNSRule（dnsConditionKeys）。
// 升级时先运行 python3 src/tools/schema_sync.py 查看新增/缺少字段。
type conditionKeyFixture struct {
	SingBox string                       `json:"singbox"`
	Tables  map[string]conditionKeyTable `json:"tables"`
}

type conditionKeyTable struct {
	GoName   string   `json:"go_name"`
	Upstream string   `json:"upstream"`
	Count    int      `json:"count"`
	SHA256   string   `json:"sha256"`
	Keys     []string `json:"keys"`
}

const conditionKeyFixturePath = "testdata/singbox-1.14.10-condition-keys.json"

func loadConditionKeyFixture(t *testing.T) conditionKeyFixture {
	t.Helper()
	data, err := os.ReadFile(conditionKeyFixturePath)
	if err != nil {
		t.Fatalf("读取条件字段夹具 %s 失败: %v（用 python3 src/tools/schema_sync.py 校验）", conditionKeyFixturePath, err)
	}
	var fx conditionKeyFixture
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatalf("解析条件字段夹具 %s 失败: %v", conditionKeyFixturePath, err)
	}
	if fx.SingBox == "" {
		t.Fatalf("条件字段夹具 %s 缺少 singbox 版本号", conditionKeyFixturePath)
	}
	return fx
}

// TestConditionKeyTablesPinnedToUpstream 把两张匹配字段表钉在 sing-box 1.14.10。
// 期望的数量、摘要与逐字段列表来自 testdata 夹具；升级核心一旦新增或移除 condition key，
// 这里会失败，提醒同步 routeConditionKeys / dnsConditionKeys
// （否则无条件规则会漏剥新字段）。届时核对上游 option 定义后更新夹具。
func TestConditionKeyTablesPinnedToUpstream(t *testing.T) {
	fx := loadConditionKeyFixture(t)
	cases := []struct {
		name string
		set  map[string]bool
	}{
		{"routeConditionKeys", routeConditionKeys},
		{"dnsConditionKeys", dnsConditionKeys},
	}
	for _, c := range cases {
		want, ok := fx.Tables[c.name]
		if !ok {
			t.Fatalf("%s: 夹具 %s 缺少该表", c.name, conditionKeyFixturePath)
		}
		if want.Upstream == "" {
			t.Errorf("%s: 夹具未标注上游类型（应为 option.RawDefaultRule / option.RawDefaultDNSRule）", c.name)
		}
		keys := make([]string, 0, len(c.set))
		for k := range c.set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) != want.Count {
			t.Fatalf("%s: 字段数 %d，期望 %d（sing-box %s）；升级核心时请同步条件表与夹具",
				c.name, len(keys), want.Count, fx.SingBox)
		}
		h := sha256.Sum256([]byte(strings.Join(keys, "\n") + "\n"))
		if got := hex.EncodeToString(h[:]); got != want.SHA256 {
			t.Fatalf("%s: 字段集合已变化 (%s)，夹具摘要 %s（sing-box %s）；核对上游后运行 python3 src/tools/schema_sync.py --update 更新",
				c.name, got, want.SHA256, fx.SingBox)
		}
		if len(want.Keys) != len(keys) {
			t.Fatalf("%s: 夹具 keys 列表 %d 项与字段数 %d 不一致", c.name, len(want.Keys), len(keys))
		}
		wantKeys := append([]string(nil), want.Keys...)
		sort.Strings(wantKeys)
		for i := range wantKeys {
			if wantKeys[i] != keys[i] {
				t.Fatalf("%s: 夹具字段与表不一致（第 %d 项：夹具 %q，实际 %q）", c.name, i, wantKeys[i], keys[i])
			}
		}
	}
}

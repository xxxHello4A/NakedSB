package config

import (
	"errors"

	"strings"
)

const RedirectPort = 7892
const redirectTag = "nsb-tcp4"

// splitIPv4 operates only on the manager's deep copy. Existing rules matching
// the IPv4 inbound by tag must keep matching both halves after the split.
func splitIPv4(doc Doc) error {
	ins := doc["inbounds"].([]any)
	var v4 map[string]any
	for _, v := range ins {
		in := v.(map[string]any)
		if in["tag"] == redirectTag || number(in["listen_port"]) == RedirectPort {
			return errors.New("混合模式保留 nsb-tcp4 和 7892 端口")
		}
		if in["type"] == "tproxy" && in["listen"] != "::1" {
			if v4 != nil || in["listen"] != "127.0.0.1" {
				return errors.New("混合模式需要唯一的 127.0.0.1:7893 入站")
			}
			v4 = in
		}
	}
	if v4 == nil {
		return errors.New("缺少 IPv4 透明入站")
	}
	tag, _ := v4["tag"].(string)
	v4["network"] = "udp"
	redir := map[string]any{"type": "redirect", "tag": redirectTag, "listen": "127.0.0.1", "listen_port": RedirectPort}
	// redirect 与 tproxy 共用 ListenOptions；只需透传两者都支持的监听字段。
	// sniff/domain_strategy 等旧版入站级字段自 sing-box 1.13 起被拒绝，不能复制。
	for _, key := range []string{"tcp_fast_open", "tcp_multi_path", "bind_interface", "routing_mark", "reuse_addr", "netns", "disable_tcp_keep_alive", "tcp_keep_alive", "tcp_keep_alive_interval", "detour"} {
		if val, ok := v4[key]; ok {
			redir[key] = val
		}
	}
	doc["inbounds"] = append(ins, redir)
	if tag != "" {
		for _, k := range []string{"route", "dns"} {
			if section, ok := doc[k].(map[string]any); ok {
				mirrorTag(section["rules"], tag)
			}
		}
	}
	return nil
}
func mirrorTag(raw any, tag string) {
	list, _ := raw.([]any)
	for _, v := range list {
		r, _ := v.(map[string]any)
		switch in := r["inbound"].(type) {
		case string:
			if in == tag {
				r["inbound"] = []any{tag, redirectTag}
			}
		case []any:
			for _, t := range in {
				if t == tag {
					r["inbound"] = append(in, redirectTag)
					break
				}
			}
		}
		mirrorTag(r["rules"], tag)
	}
}

// Recheck a cached derived config before starting without config.json. Never
// silently run a stale interface policy or another mode's listener set.
func VerifyRuntime(data []byte, hybrid bool) error {
	doc, e := Parse(data)
	if e != nil {
		return e
	}
	route, _ := doc["route"].(map[string]any)
	if route["auto_detect_interface"] != false {
		return errors.New("运行配置未关闭接口绑定，请重新应用配置")
	}
	found := false
	udpOnly := false
	for _, v := range doc["inbounds"].([]any) {
		in := v.(map[string]any)
		if in["type"] == "redirect" && in["listen"] == "127.0.0.1" && number(in["listen_port"]) == RedirectPort && in["tag"] == redirectTag {
			found = true
		}
		if in["type"] == "tproxy" && in["listen"] == "127.0.0.1" {
			udpOnly = in["network"] == "udp"
		}
	}
	if found != hybrid || udpOnly != hybrid {
		return errors.New("运行配置模式与设置不一致，请恢复 config.json 后再启动")
	}
	return nil
}

// sing-box 1.14 accepts a tag list and {tag} in remote URLs. Validate every
// tag rather than rejecting a whole Sub-Store document for using this format.
func ruleTags(m map[string]any, seen map[string]bool) error {
	tags, list := m["tag"].([]any)
	if !list {
		tags = []any{m["tag"]}
	} else {
		u, _ := m["url"].(string)
		if m["type"] != "remote" || len(tags) == 0 || !strings.Contains(u, "{tag}") {
			return errors.New("规则集标签数组需要远程 {tag} 模板")
		}
	}
	for _, raw := range tags {
		tag, ok := raw.(string)
		if !ok || strings.TrimSpace(tag) == "" || seen[tag] {
			return errors.New("规则集标签缺失或重复")
		}
		if list && (strings.ContainsAny(tag, "/\\?#% \r\n\t") || tag == ".." || tag == ".") {
			return errors.New("模板标签包含非法路径字符")
		}
		seen[tag] = true
	}
	return nil
}

package events

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestCoalescerDebounceAndStormCap(t *testing.T) {
	c := NewCoalescer()
	base := time.Now()
	if _, ok := c.Deadline(); ok {
		t.Fatal("空状态不应有截止时间")
	}
	if fire := c.Add(KindLink, base, false); fire {
		t.Fatal("第一条消息不应立即触发")
	}
	if fire := c.Add(KindAddr4, base.Add(100*time.Millisecond), false); fire {
		t.Fatal("第二条消息仍在防抖窗口内")
	}
	dl, ok := c.Deadline()
	if !ok || !dl.Equal(base.Add(100*time.Millisecond).Add(DefaultDebounce)) {
		t.Fatalf("防抖截止时间不符: %v", dl)
	}
	fired := false
	for i := 1; i <= 30; i++ {
		now := base.Add(time.Duration(i) * 80 * time.Millisecond)
		if c.Add(KindRoute, now, false) {
			fired = true
			if d := now.Sub(base); d > DefaultMaxDelay {
				t.Fatalf("风暴上限应在 2s 内触发，实际 %v", d)
			}
			break
		}
		if dl, ok := c.Deadline(); ok && dl.Sub(base) > DefaultMaxDelay {
			t.Fatalf("截止时间超过风暴上限: %v", dl.Sub(base))
		}
	}
	if !fired {
		t.Fatal("持续风暴必须触发一次判定")
	}
	ev := c.Drain()
	if len(ev.Kinds) == 0 {
		t.Fatal("事件应包含类型")
	}
	if _, ok := c.Deadline(); ok {
		t.Fatal("Drain 后应回到空闲")
	}
	c.Add("", base, true)
	ev = c.Drain()
	if !ev.Overflow {
		t.Fatal("丢失消息应标记 overflow")
	}
}

func TestCoalescerDeduplicatesKinds(t *testing.T) {
	c := NewCoalescer()
	now := time.Now()
	for i := 0; i < 5; i++ {
		c.Add(KindAddr6, now, false)
	}
	ev := c.Drain()
	if len(ev.Kinds) != 1 || ev.Kinds[0] != KindAddr6 {
		t.Fatalf("同类型应合并: %v", ev.Kinds)
	}
}

func nlMsg(msgType uint16, body []byte) []byte {
	buf := make([]byte, 16+len(body))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.LittleEndian.PutUint16(buf[4:6], msgType)
	binary.LittleEndian.PutUint16(buf[6:8], 0x4)
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	copy(buf[16:], body)
	return buf
}

func rtattr(typ uint16, val []byte) []byte {
	l := 4 + len(val)
	padded := (l + 3) &^ 3
	buf := make([]byte, padded)
	binary.LittleEndian.PutUint16(buf[0:2], uint16(l))
	binary.LittleEndian.PutUint16(buf[2:4], typ)
	copy(buf[4:], val)
	return buf
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func TestParseBufferFiltersOwnResources(t *testing.T) {
	f := OwnedResources()
	rule := make([]byte, 12)
	rule[0] = 2
	body := append(rule, rtattr(rtattrPriority, u32(6800))...)
	body = append(body, rtattr(rtattrFwmark, u32(0x10000000))...)
	body = append(body, rtattr(rtattrFwmask, u32(0x10000000))...)
	body = append(body, rtattr(rtattrTable, u32(7100))...)

	other := make([]byte, 12)
	other[0] = 2
	obody := append(other, rtattr(rtattrPriority, u32(10000))...)
	obody = append(obody, rtattr(rtattrTable, u32(1009))...)

	route := make([]byte, 12)
	route[0] = 2
	rbody := append(append([]byte{}, route...), rtattr(rtattrTable, u32(7100))...)
	froute := make([]byte, 12)
	froute[0] = 2
	fbody := append(append([]byte{}, froute...), rtattr(rtattrTable, u32(1001))...)

	addr := []byte{2, 24, 0, 0, 2, 0, 0, 0}
	addrZero := []byte{2, 24, 0, 0, 0, 0, 0, 0}

	link := make([]byte, 16)
	binary.LittleEndian.PutUint32(link[8:12], iffUp)
	binary.LittleEndian.PutUint32(link[12:16], iffUp)
	linkNoise := make([]byte, 16)
	binary.LittleEndian.PutUint32(linkNoise[8:12], 0x8000)
	binary.LittleEndian.PutUint32(linkNoise[12:16], 0x8000)

	var buf []byte
	buf = append(buf, nlMsg(rtmNewRule, body)...)
	buf = append(buf, nlMsg(rtmNewRule, obody)...)
	buf = append(buf, nlMsg(rtmNewRoute, rbody)...)
	buf = append(buf, nlMsg(rtmNewRoute, fbody)...)
	buf = append(buf, nlMsg(rtmNewAddr, addr)...)
	buf = append(buf, nlMsg(rtmNewAddr, addrZero)...)
	buf = append(buf, nlMsg(rtmNewLink, link)...)
	buf = append(buf, nlMsg(rtmNewLink, linkNoise)...)
	buf = append(buf, nlMsg(0x99, nil)...)
	buf = append(buf, nlMsg(nlmsgError, u32(0))...)

	msgs, truncated := ParseBuffer(buf, f)
	if truncated {
		t.Fatal("不应截断")
	}
	var kinds []string
	for _, m := range msgs {
		if !m.Relevant {
			continue
		}
		kinds = append(kinds, m.Kind)
	}
	want := []string{KindRule, KindRoute, KindAddr4, KindLink}
	if len(kinds) != len(want) {
		t.Fatalf("过滤结果不符: %v", kinds)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("过滤结果不符: %v", kinds)
		}
	}
	selfCount := 0
	for _, m := range msgs {
		if m.Kind == KindSelf {
			selfCount++
		}
	}
	if selfCount != 2 {
		t.Fatalf("应识别 2 条自有资源消息，实际 %d", selfCount)
	}
}

func TestParseBufferDetectsOverflow(t *testing.T) {
	buf := nlMsg(nlmsgError, u32(^uint32(enoBufs-1)))
	msgs, _ := ParseBuffer(buf, OwnedResources())
	if len(msgs) != 1 || !msgs[0].Overflow {
		t.Fatalf("ENOBUFS 应标记 overflow: %+v", msgs)
	}
	msgs, _ = ParseBuffer(nlMsg(nlmsgOverrun, nil), OwnedResources())
	if len(msgs) != 1 || !msgs[0].Overflow {
		t.Fatalf("OVERRUN 应标记 overflow: %+v", msgs)
	}
}

func fsEvent(mask uint32, name string) []byte {
	n := (16 + len(name) + 1 + 3) &^ 3
	buf := make([]byte, n)
	binary.LittleEndian.PutUint32(buf[0:4], 1)
	binary.LittleEndian.PutUint32(buf[4:8], mask)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(name)+1))
	copy(buf[16:], name)
	return buf
}

func TestParseFsBufferOnlyWatchesModuleFlags(t *testing.T) {
	var buf []byte
	buf = append(buf, fsEvent(inCreate, "disable")...)
	buf = append(buf, fsEvent(inDelete, "remove")...)
	buf = append(buf, fsEvent(inCloseWrite, "update")...)
	buf = append(buf, fsEvent(inCreate, "logs")...)
	buf = append(buf, fsEvent(inCreate, "module.prop")...)
	buf = append(buf, fsEvent(inAttrib, "cache")...)
	evs, overflow := ParseFsBuffer(buf)
	if overflow {
		t.Fatal("不应溢出")
	}
	if len(evs) != 3 {
		t.Fatalf("只应关注 disable/remove/update，实际 %+v", evs)
	}
	if evs[0].Kind != "module_disable" || evs[1].Kind != "module_remove" || evs[2].Kind != "module_update" {
		t.Fatalf("事件类型不符: %+v", evs)
	}
	ov, overflow := ParseFsBuffer(append(fsEvent(inQOverflow, ""), fsEvent(inIgnored, "")...))
	if !overflow || len(ov) != 0 {
		t.Fatalf("溢出应被上报: %+v overflow=%t", ov, overflow)
	}
	rm, _ := ParseFsBuffer(fsEvent(inDeleteSelf, ""))
	if len(rm) != 1 || rm[0].Kind != "module_remove" {
		t.Fatalf("目录删除应视为卸载: %+v", rm)
	}
}

func TestSchedulerIsOneShotAndDisarmable(t *testing.T) {
	s := NewScheduler()
	if s.Armed() {
		t.Fatal("默认应为空闲")
	}
	s.Set(time.Now().Add(30 * time.Millisecond))
	if !s.Armed() || s.C() == nil {
		t.Fatal("设置后应处于待触发状态")
	}
	select {
	case <-s.C():
	case <-time.After(time.Second):
		t.Fatal("定时器未触发")
	}
	s.Set(time.Time{})
	if s.Armed() || s.C() != nil {
		t.Fatal("零截止时间应关闭定时器")
	}
	if got := Earliest(time.Time{}, time.Now().Add(time.Minute), time.Now().Add(time.Second)); time.Until(got) > 2*time.Second {
		t.Fatalf("Earliest 选择错误: %v", got)
	}
	if !Earliest().IsZero() {
		t.Fatal("空集合应返回零值")
	}
}

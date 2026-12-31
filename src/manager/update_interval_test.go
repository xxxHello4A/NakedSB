package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The timer interval comes from Desired.AutoUpdateInterval (minutes), with the
// 15..43200 bounds clamped by store.Normalize; a bad in-memory value falls back
// to 24 hours.
func TestUpdateIntervalFromConfig(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)

	if got := d.updateInterval(); got != 1440*time.Minute {
		t.Fatalf("默认间隔应为 1440 分钟，实际 %v", got)
	}
	d.st.Desired.AutoUpdateInterval = 60
	if got := d.updateInterval(); got != time.Hour {
		t.Fatalf("60 分钟应得到 1 小时，实际 %v", got)
	}
	for _, bad := range []int{0, 14, 43201} {
		d.st.Desired.AutoUpdateInterval = bad
		if got := d.updateInterval(); got != 1440*time.Minute {
			t.Errorf("越界值 %d 应回退到 24 小时，实际 %v", bad, got)
		}
	}
}

func TestArmAndAdvanceUseConfiguredInterval(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.AutoUpdateInterval = 60

	before := time.Now()
	d.armUpdate()
	if d.nextUpdateAt.Before(before.Add(59*time.Minute)) || d.nextUpdateAt.After(time.Now().Add(61*time.Minute)) {
		t.Fatalf("armUpdate 应按 60 分钟安排: %v", d.nextUpdateAt)
	}
	// An armed timer is not moved again by armUpdate.
	first := d.nextUpdateAt
	d.armUpdate()
	if !d.nextUpdateAt.Equal(first) {
		t.Fatalf("已安排的截止时间不应被 armUpdate 改动: %v -> %v", first, d.nextUpdateAt)
	}

	// advanceUpdate moves by whole intervals, anchored on the old deadline.
	due := time.Now().Add(-90 * time.Minute)
	d.nextUpdateAt = due
	d.advanceUpdate()
	want := due.Add(2 * time.Hour) // 90 min overdue at 60-minute steps → two steps
	if !d.nextUpdateAt.Equal(want) {
		t.Fatalf("应按 60 分钟整步前移: want %v got %v", want, d.nextUpdateAt)
	}
}

func TestCmdAutoUpdateIntervalSetRearms(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)

	resp := d.cmdAutoUpdateInterval([]string{"get"})
	if !resp.OK || !strings.Contains(resp.Output, "auto_update_interval=1440") {
		t.Fatalf("默认 get 应返回 1440: %+v %q", resp, resp.Output)
	}
	for _, bad := range []string{"14", "43201", "abc", "15.5", "1;id"} {
		r := d.cmdAutoUpdateInterval([]string{"set", bad})
		if r.OK {
			t.Errorf("非法值 %q 必须被拒绝", bad)
		}
		if d.st.Desired.AutoUpdateInterval != 1440 {
			t.Fatalf("被拒绝的输入不得改动状态: %d", d.st.Desired.AutoUpdateInterval)
		}
	}

	// With auto-update OFF the value is stored but no timer is armed.
	d.nextUpdateAt = time.Time{}
	if r := d.cmdAutoUpdateInterval([]string{"set", "30"}); !r.OK {
		t.Fatalf("set 30 应成功: %+v", r.Error)
	}
	if d.st.Desired.AutoUpdateInterval != 30 || !d.nextUpdateAt.IsZero() {
		t.Fatalf("未开启自动更新不得安排定时器: interval=%d next=%v", d.st.Desired.AutoUpdateInterval, d.nextUpdateAt)
	}

	// With auto-update ON and the service running, a new interval is armed from now.
	d.st.Desired.AutoUpdate = true
	d.st.Desired.Running = true
	d.nextUpdateAt = time.Now().Add(24 * time.Hour)
	if r := d.cmdAutoUpdateInterval([]string{"set", "15"}); !r.OK {
		t.Fatalf("set 15 应成功: %+v", r.Error)
	}
	delta := time.Until(d.nextUpdateAt)
	if delta < 14*time.Minute || delta > 16*time.Minute {
		t.Fatalf("修改间隔后应立即重排到约 15 分钟后，实际 %v", delta)
	}
}

// A failed state write must leave the in-memory value and the timer exactly as
// they were: the reply says "unchanged", so the daemon has to agree.
func TestCmdAutoUpdateIntervalPersistFailureRollsBack(t *testing.T) {
	p := testPaths(t)
	d := newTestDaemon(t, p, false)
	d.st.Desired.AutoUpdate = true
	d.st.Desired.Running = true
	d.st.Desired.AutoUpdateInterval = 60
	fixed := time.Now().Add(42 * time.Minute).Truncate(time.Second)
	d.nextUpdateAt = fixed

	orig := persistState
	persistState = func(*daemon) error { return errors.New("模拟写入失败") }
	t.Cleanup(func() { persistState = orig })

	r := d.cmdAutoUpdateInterval([]string{"set", "30"})
	if r.OK {
		t.Fatal("写盘失败必须报错")
	}
	if d.st.Desired.AutoUpdateInterval != 60 {
		t.Fatalf("写盘失败后内存间隔必须回滚为 60，实际 %d", d.st.Desired.AutoUpdateInterval)
	}
	if !d.nextUpdateAt.Equal(fixed) {
		t.Fatalf("写盘失败后定时器必须回滚，实际 %v", d.nextUpdateAt)
	}
}

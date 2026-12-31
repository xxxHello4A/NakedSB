package netrules

import "testing"

func TestBareMarkMatchCoversAllBits(t *testing.T) {
	masks := MarkMatchMasks([][]string{{"-m", "connmark", "--mark", "0x0", "-j", "ACCEPT"}})
	if len(masks) != 1 || masks[0] != 0xffffffff {
		t.Fatalf("bare --mark must mask all 32 bits, got %x", masks)
	}
	masks = MarkMatchMasks([][]string{{"-m", "connmark", "--mark", "0x10000000/0x10000000", "-j", "ACCEPT"}})
	if len(masks) != 1 || masks[0] != 0x10000000 {
		t.Fatalf("explicit mask: %x", masks)
	}
}

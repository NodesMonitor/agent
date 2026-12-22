package host

import "testing"

func TestParsers(t *testing.T) {
	if len(Load("0.00 0.01 2.50 1/5")) != 3 || Load("0 NaN 2") != nil || Load("1 2") != nil {
		t.Fatal("load average")
	}
	n := Network("lo: 4 0 0 0 0 0 0 0 4\neth0: 0 12 0 0 0 0 0 0 123\ninvalid: -1")
	if len(n) != 1 || n[0].Name != "eth0" || n[0].Traffic.InputBytes == nil || *n[0].Traffic.OutputBytes != 123 {
		t.Fatal(n)
	}
	if c := Pair([]string{"2", "3"}, 0, 1, 512); c.GetInputBytes() != 1024 || c.GetOutputBytes() != 1536 {
		t.Fatal(c)
	}
}

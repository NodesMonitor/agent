package main

import "testing"

func TestHostMounts(t *testing.T) {
	id, path, kind := mount("12 1 8:2 / /mnt/a\\040b rw shared:1 - ext4 /dev/sda2 rw")
	if id != "8:2" || path != "/mnt/a b" || kind != "ext4" {
		t.Fatal(id, path, kind)
	}
	for _, line := range []string{"bad", "1 1 0:1 / / rw - overlay overlay rw", "1 1 0:1 / /mnt rw - nfs server:/a rw"} {
		if _, p, _ := mount(line); p != "" {
			t.Fatal(p)
		}
	}
	routes := defaults("ens3 00000000 00112233 0003 0 0 100 00000000\nbr0 00110000 0 0 0 0 0 00FFFFFF", "")
	if len(routes) != 1 || !routes["ens3"] {
		t.Fatal(routes)
	}
}

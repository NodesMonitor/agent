package main

import "testing"

func TestRepeatedEnrollment(t *testing.T) {
	cfg := config{Node: "a", Endpoint: "panel:443", Key: "existing"}
	if !sameRegistration(cfg, "panel:443", "a.reissued\n") || sameRegistration(cfg, "other:443", "a.valid") || sameRegistration(cfg, "panel:443", "b.valid") || sameRegistration(cfg, "panel:443", "a.") {
		t.Fatal("only the original node on the same panel can be reused")
	}
}

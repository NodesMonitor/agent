package updates

import "os"

func (op *operation) rollback(reason string) error {
	_, backup, _ := op.paths()
	data, err := os.ReadFile(backup)
	_ = op.save("rolling_back", reason, false)
	if err != nil || !op.replace(data) {
		return op.save("failed", "rollback_failed", false)
	}
	return op.save("failed", reason, true)
}

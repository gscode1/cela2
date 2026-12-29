package runtime

import "testing"

func TestMemoryBudgetMiB(t *testing.T) {
	for _, tc := range []struct{ total, want int }{
		{0, 512},
		{512, 512},
		{1024, 512},
		{1280, 512},
		{1281, 513},
		{1950, 1182},
		{3920, 3152},
		{64000, 63232},
	} {
		if got := MemoryBudgetMiB(tc.total); got != tc.want {
			t.Errorf("MemoryBudgetMiB(%d) = %d, want %d", tc.total, got, tc.want)
		}
	}
}

func TestParseMemTotalMiB(t *testing.T) {
	for _, tc := range []struct {
		name, meminfo string
		want          int
		wantErr       bool
	}{
		{name: "typical", meminfo: "MemTotal:        4014080 kB\nMemFree:          123456 kB\nMemAvailable:    2000000 kB\n", want: 3920},
		{name: "rounds down", meminfo: "MemTotal: 2047 kB\n", want: 1},
		{name: "no unit or newline", meminfo: "MemTotal: 1048576", want: 1024},
		{name: "not first, CRLF", meminfo: "MemFree: 1024 kB\r\n\r\nMemTotal:\t2097152 kB\r\n", want: 2048},
		{name: "empty", meminfo: "", wantErr: true},
		{name: "missing", meminfo: "MemFree: 1024 kB\nSwapTotal: 2048 kB\n", wantErr: true},
		{name: "similar key", meminfo: "MemTotalExtra: 1024 kB\n", wantErr: true},
		{name: "no value", meminfo: "MemTotal:\nMemFree: 1024 kB\n", wantErr: true},
		{name: "zero", meminfo: "MemTotal: 0 kB\n", wantErr: true},
		{name: "negative", meminfo: "MemTotal: -1024 kB\n", wantErr: true},
		{name: "garbage", meminfo: "MemTotal: lots kB\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMemTotalMiB([]byte(tc.meminfo))
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("got %d, %v; want %d, error %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestSandboxMemoryChargeMiB(t *testing.T) {
	for _, tc := range []struct{ memory, want int }{
		{0, 576},
		{32, 576},
		{63, 576},
		{64, 128},
		{512, 576},
		{1024, 1088},
	} {
		if got := SandboxMemoryChargeMiB(tc.memory); got != tc.want {
			t.Errorf("SandboxMemoryChargeMiB(%d) = %d, want %d", tc.memory, got, tc.want)
		}
	}
}

package scan

import (
	"fmt"
	"strings"
	"testing"
)

const prose = `The quarterly report shows that revenue grew by 12 percent, mostly because of
the new subscription plans. Support tickets about billing went down, see issue 4821 and the
summary at https://docs.example.com/reports/q3 for details. Please review the numbers in
table 4 before Thursday and tell the team which instructions in the checklist are unclear.
`

func BenchmarkScan(b *testing.B) {
	e, err := New(Options{})
	if err != nil {
		b.Fatal(err)
	}
	for _, size := range []int{1 << 10, 16 << 10, 256 << 10} {
		text := strings.Repeat(prose, size/len(prose)+1)[:size]
		b.Run(fmt.Sprintf("%dKB", size>>10), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := e.ScanText(Input, text); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

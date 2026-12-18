package qr

import (
	"errors"
	"fmt"
	"html/template"
	"strings"
)

type version struct {
	data, ecc, blocks int
}

var versions = []version{
	{19, 7, 1},
	{34, 10, 1},
	{55, 15, 1},
	{80, 20, 1},
	{108, 26, 1},
	{136, 18, 2},
}

const formatL0 = 0b111011111000100

var ErrTooLong = errors.New("the text is too long for a QR code here")

func Encode(text string) ([][]bool, error) {
	for index, v := range versions {
		if len(text) <= v.data-2 {
			return draw(index+1, codewords(v, []byte(text))), nil
		}
	}
	return nil, ErrTooLong
}

func codewords(v version, text []byte) []byte {
	var bits []bool
	put := func(value, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, value>>i&1 == 1)
		}
	}
	put(0b0100, 4)
	put(len(text), 8)
	for _, b := range text {
		put(int(b), 8)
	}
	put(0, min(4, v.data*8-len(bits)))
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	data := make([]byte, 0, v.data)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for _, bit := range bits[i : i+8] {
			b <<= 1
			if bit {
				b |= 1
			}
		}
		data = append(data, b)
	}
	for pad := 0; len(data) < v.data; pad++ {
		data = append(data, []byte{0xec, 0x11}[pad%2])
	}
	size := v.data / v.blocks
	divisor := generator(v.ecc)
	var blocks, eccs [][]byte
	for b := range v.blocks {
		block := data[b*size : (b+1)*size]
		blocks = append(blocks, block)
		eccs = append(eccs, remainder(block, divisor))
	}
	var out []byte
	for i := range size {
		for _, block := range blocks {
			out = append(out, block[i])
		}
	}
	for i := range v.ecc {
		for _, ecc := range eccs {
			out = append(out, ecc[i])
		}
	}
	return out
}

func multiply(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		carry := z & 0x80
		z <<= 1
		if carry != 0 {
			z ^= 0x1d
		}
		if y>>i&1 == 1 {
			z ^= x
		}
	}
	return z
}

func generator(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range result {
			result[j] = multiply(result[j], root)
			if j+1 < len(result) {
				result[j] ^= result[j+1]
			}
		}
		root = multiply(root, 2)
	}
	return result
}

func remainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i := range result {
			result[i] ^= multiply(divisor[i], factor)
		}
	}
	return result
}

func draw(v int, data []byte) [][]bool {
	size := 17 + 4*v
	dark := make([][]bool, size)
	fixed := make([][]bool, size)
	for i := range size {
		dark[i] = make([]bool, size)
		fixed[i] = make([]bool, size)
	}
	set := func(row, col int, on bool) {
		dark[row][col], fixed[row][col] = on, true
	}
	for i := range size {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	for _, centre := range [][2]int{{3, 3}, {3, size - 4}, {size - 4, 3}} {
		for dr := -4; dr <= 4; dr++ {
			for dc := -4; dc <= 4; dc++ {
				row, col := centre[0]+dr, centre[1]+dc
				if row >= 0 && row < size && col >= 0 && col < size {
					ring := max(abs(dr), abs(dc))
					set(row, col, ring != 2 && ring != 4)
				}
			}
		}
	}
	if v > 1 {
		at := size - 7
		for dr := -2; dr <= 2; dr++ {
			for dc := -2; dc <= 2; dc++ {
				set(at+dr, at+dc, max(abs(dr), abs(dc)) != 1)
			}
		}
	}
	bit := func(i int) bool { return formatL0>>i&1 == 1 }
	for i := range 6 {
		set(i, 8, bit(i))
	}
	set(7, 8, bit(6))
	set(8, 8, bit(7))
	set(8, 7, bit(8))
	for i := 9; i < 15; i++ {
		set(8, 14-i, bit(i))
	}
	for i := range 8 {
		set(8, size-1-i, bit(i))
	}
	for i := 8; i < 15; i++ {
		set(size-15+i, 8, bit(i))
	}
	set(size-8, 8, true)
	i := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vertical := range size {
			for j := range 2 {
				col := right - j
				row := vertical
				if (right+1)&2 == 0 {
					row = size - 1 - vertical
				}
				if fixed[row][col] {
					continue
				}
				if i < len(data)*8 {
					dark[row][col] = data[i>>3]>>(7-i&7)&1 == 1
					i++
				}
				if (row+col)%2 == 0 {
					dark[row][col] = !dark[row][col]
				}
			}
		}
	}
	return dark
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func SVG(m [][]bool) template.HTML {
	side := len(m) + 8
	var path strings.Builder
	for row, line := range m {
		for col, on := range line {
			if on {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", col+4, row+4)
			}
		}
	}
	return template.HTML(fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code"><path fill="currentColor" d="%s"/></svg>`, side, side, path.String()))
}

package main

import "os"

func main() {
	acc := 0
	for i := 1; i <= 10; i++ {
		acc += i * i
	}
	os.Exit(acc % 256)
}

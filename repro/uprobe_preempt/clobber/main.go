package main

import "time"

func main() {
	for {
		end := time.Now().Add(300 * time.Microsecond)
		for time.Now().Before(end) {
		}
		time.Sleep(time.Millisecond)
	}
}

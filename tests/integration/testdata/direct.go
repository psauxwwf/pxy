// A deliberately static Go network client: its direct syscalls bypass the shim.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func main() {
	c, err := net.DialTimeout("tcp4", os.Args[1], 5*time.Second)
	if err != nil {
		panic(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("diagnostic-secret-payload")
	if _, err := c.Write(payload); err != nil {
		panic(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, payload) {
		panic(fmt.Sprintf("unexpected reply: %q %v", reply, err))
	}
	fmt.Println("OK")
}

package server

import (
	"net"
	"os"
	"strings"
)

// sdNotify sends a systemd notification datagram to NOTIFY_SOCKET, if set.
func sdNotify(state string) error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.Dial("unixgram", sock)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}

func sdNotifyWatchdog() {
	_ = sdNotify("WATCHDOG=1")
}

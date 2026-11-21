package guestos

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const MacConsoleOpen = "native-console-open"

// OpenMacConsole only attaches to the profile's bound, already running guest.
// No caller-provided socket, address, or input is forwarded to the hostagent.
func OpenMacConsole(ctx context.Context, profile string) error {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return errors.New("此主机不支持原生 macOS 客机控制台")
	}
	bound, err := LoadMacOSProfile(profile)
	if err != nil || bound == nil || bound.SetupID != "" {
		return errors.New("请先启动已完成设置的本机 macOS 客机")
	}
	socket := filepath.Join(profile, "state", "lima", bound.Instance, "cage-login.sock")
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return errors.New("客机控制台尚未就绪。若客机由旧版 Cage 启动，请停止后用维护版重新启动")
	}
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return errors.New("无法连接客机控制台，请确认环境正在运行")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := json.NewEncoder(conn).Encode(MacLoginRequest{Action: MacConsoleOpen}); err != nil {
		return errors.New("无法打开客机控制台，请重试")
	}
	var result MacLoginReply
	if json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&result) != nil || !result.ConsoleOpened {
		return errors.New("客机控制台尚未就绪。若客机由旧版 Cage 启动，请停止后用维护版重新启动")
	}
	return nil
}

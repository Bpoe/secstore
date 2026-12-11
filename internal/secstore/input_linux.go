package secstore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

func readSecret(stdin *os.File, stderr io.Writer) (secret []byte, err error) {
	// Reopen the terminal with a separate file description so nonblocking
	// reads do not change the shell's stdin. Polling lets signals cancel the
	// prompt even if the terminal never supplies a line.
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", stdin.Fd()), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open terminal: %w", err)
	}
	defer unix.Close(fd)

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer signal.Stop(interrupt)

	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	settings, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	settings.Lflag &^= unix.ECHO | unix.ECHONL
	settings.Lflag |= unix.ICANON | unix.ISIG
	settings.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, settings); err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, term.Restore(fd, state))
		if err != nil {
			clear(secret)
		}
	}()

	if _, err := fmt.Fprint(stderr, "Enter secret: "); err != nil {
		return nil, err
	}
	defer fmt.Fprintln(stderr)

	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		select {
		case <-interrupt:
			return nil, errors.New("secret input interrupted")
		default:
		}
		ready, err := unix.Poll(poll, 50)
		if errors.Is(err, unix.EINTR) || (err == nil && ready == 0) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("wait for terminal input: %w", err)
		}
		secret, err := term.ReadPassword(fd)
		select {
		case <-interrupt:
			clear(secret)
			return nil, errors.New("secret input interrupted")
		default:
		}
		if err != nil {
			clear(secret)
			return nil, fmt.Errorf("read terminal secret: %w", err)
		}
		return secret, nil
	}
}

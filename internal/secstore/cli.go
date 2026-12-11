package secstore

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/term"
)

const defaultVaultDir = "/var/lib/secstore"

const usage = `Usage:
  secstore add --name <name>        # prompts on a terminal or reads stdin to EOF
  secstore get --name <name> [--vault <vault>]
  secstore remove --name <name>
  secstore hydrate

Environment overrides:
  SECSTORE_VAULT_DIR   default: /var/lib/secstore
  SECSTORE_RUN_DIR     default: /run/secrets-store
  SECSTORE_RUN_SIZE    default: 16M
  SECSTORE_FILE_MODE   default: 0400
`

type config struct {
	vaultDir string
	runDir   string
	runSize  string
	fileMode os.FileMode
}

var (
	namePartPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	sizePattern     = regexp.MustCompile(`^[1-9][0-9]*([kKmMgGtTpP]|%)?$`)
	modePattern     = regexp.MustCompile(`^0?[0-7]{3}$`)
)

func validateName(name string) error {
	if name == "" {
		return errors.New("secret name is required")
	}
	for _, part := range strings.Split(name, "/") {
		if !namePartPattern.MatchString(part) {
			return fmt.Errorf("invalid secret name component: %q", part)
		}
	}
	return nil
}

func loadConfig(getenv func(string) string) (config, error) {
	value := func(key, fallback string) string {
		if s := getenv(key); s != "" {
			return s
		}
		return fallback
	}
	c := config{
		vaultDir: value("SECSTORE_VAULT_DIR", defaultVaultDir),
		runDir:   value("SECSTORE_RUN_DIR", "/run/secrets-store"),
		runSize:  value("SECSTORE_RUN_SIZE", "16M"),
	}
	var err error
	if c.vaultDir, err = filepath.Abs(c.vaultDir); err != nil {
		return c, fmt.Errorf("resolve vault directory: %w", err)
	}
	if c.runDir, err = filepath.Abs(c.runDir); err != nil {
		return c, fmt.Errorf("resolve runtime directory: %w", err)
	}
	if within(c.vaultDir, c.runDir) || within(c.runDir, c.vaultDir) {
		return c, errors.New("vault and runtime directories must be separate, non-overlapping trees")
	}
	if !sizePattern.MatchString(c.runSize) {
		return c, errors.New("SECSTORE_RUN_SIZE must be a positive size in bytes, with an optional K/M/G/T/P or % suffix")
	}
	mode := value("SECSTORE_FILE_MODE", "0400")
	if !modePattern.MatchString(mode) {
		return c, errors.New("SECSTORE_FILE_MODE must be an octal permission mode between 0000 and 0777")
	}
	n, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return c, fmt.Errorf("parse SECSTORE_FILE_MODE: %w", err)
	}
	c.fileMode = os.FileMode(n)
	return c, nil
}

func within(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func parseArgs(args []string) (command, name, vault string, help bool, err error) {
	vault = "secstore"
	if len(args) == 0 {
		help = true
		return
	}
	command = args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	switch command {
	case "-h", "--help", "help":
		help = true
		return
	case "add", "get", "remove":
		flags.StringVar(&name, "name", "", "secret name")
	case "hydrate":
	default:
		err = fmt.Errorf("unknown command: %s", command)
		return
	}
	if command == "get" {
		flags.StringVar(&vault, "vault", vault, "logical vault name")
	}
	if err = flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return command, name, vault, true, nil
		}
		return
	}
	if flags.NArg() != 0 {
		err = fmt.Errorf("unexpected argument for %s: %s", command, flags.Arg(0))
		return
	}
	if command != "hydrate" {
		err = validateName(name)
	}
	return
}

// Run executes a command using the supplied streams and process environment.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	command, name, vault, help, err := parseArgs(args)
	if err != nil {
		return err
	}
	if help {
		_, err = io.WriteString(stderr, usage)
		return err
	}
	if err := requireRoot(); err != nil {
		return err
	}
	if vault != "secstore" {
		return nil
	}
	if command == "get" {
		path := os.Getenv("SECSTORE_VAULT_DIR")
		if path == "" {
			path = defaultVaultDir
		}
		s := store{config: config{vaultDir: path}}
		return s.get(name, stdout)
	}
	c, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	if f, ok := stdin.(*os.File); command == "add" && ok && term.IsTerminal(int(f.Fd())) {
		if _, err := fmt.Fprint(stderr, "Enter secret: "); err != nil {
			return err
		}
		line, err := bufio.NewReader(f).ReadString('\n')
		if err != nil {
			return fmt.Errorf("read terminal secret: %w", err)
		}
		stdin = strings.NewReader(strings.TrimSuffix(line, "\n"))
	}
	s := store{config: c, log: stderr, prepareRuntime: ensureRuntime, checkRuntime: checkRuntimeMount}
	return s.execute(command, name, stdin)
}

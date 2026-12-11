package secstore

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGet(t *testing.T) {
	s := testStore(t)
	var out, log bytes.Buffer
	s.log = &log
	get := func(name string, want []byte) {
		t.Helper()
		out.Reset()
		if err := s.get(name, &out); err != nil || !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("get %q returned incorrect bytes or an error: %v", name, err)
		}
	}
	get("missing", nil)
	assertMissing(t, s.vaultDir)
	for _, value := range [][]byte{nil, []byte("  synthetic secret \t\nline 2\n"), {0, 255, '\n'}} {
		execute(t, s, "add", "app/nested/key", value)
		get("app/nested/key", value)
		assertMissing(t, s.runDir)
	}
	execute(t, s, "hydrate", "", nil)
	execute(t, s, "add", "app/nested/key", []byte("synthetic replacement"))
	get("app/nested/key", []byte("synthetic replacement"))
	get("app/nested/missing", nil)
	if strings.Contains(log.String(), "synthetic") {
		t.Fatal("plaintext appeared in diagnostics")
	}
	if err := os.Remove(filepath.Join(s.vaultDir, ".lock")); err != nil {
		t.Fatal(err)
	}
	get("app/nested/key", []byte("synthetic replacement"))
	assertMissing(t, filepath.Join(s.vaultDir, ".lock"))
}

func TestGetFailuresWithNoPlaintext(t *testing.T) {
	for _, failure := range []string{"truncated", "corrupted", "missing identity", "invalid identity", "symlink", "symlink parent", "writable parent", "wrong type", "invalid name"} {
		t.Run(failure, func(t *testing.T) {
			s := testStore(t)
			name := "app/deep/key"
			marker := "synthetic-private-data"
			execute(t, s, "add", name, bytes.Repeat([]byte(marker), 10000))
			blob := filepath.Join(s.vaultDir, "secrets", name+".age")
			key := filepath.Join(s.vaultDir, "identity.txt")
			var err error
			switch failure {
			case "truncated":
				data := readFile(t, blob)
				err = os.Truncate(blob, int64(len(data)-5))
			case "corrupted":
				data := readFile(t, blob)
				data[len(data)-5] ^= 1
				err = os.WriteFile(blob, data, 0600)
			case "missing identity":
				err = os.Remove(key)
			case "invalid identity":
				err = os.WriteFile(key, []byte(marker), 0600)
			case "symlink":
				err = os.Symlink("key.age", filepath.Join(filepath.Dir(blob), "other.age"))
				name = "app/deep/other"
			case "symlink parent":
				err = os.Symlink("deep", filepath.Join(filepath.Dir(filepath.Dir(blob)), "alias"))
				name = "app/alias/key"
			case "writable parent":
				err = os.Chmod(filepath.Dir(blob), 0777)
			case "wrong type":
				err = os.Mkdir(filepath.Join(filepath.Dir(blob), "directory.age"), 0700)
				name = "app/deep/directory"
			case "invalid name":
				name = "../identity.txt"
			}
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := s.get(name, &out); err == nil || out.Len() != 0 || strings.Contains(err.Error(), marker) {
				t.Fatal("failed retrieval must report an error without emitting plaintext")
			}
		})
	}
}

func TestMissingIdentityDoesNotReplaceVault(t *testing.T) {
	s := testStore(t)
	execute(t, s, "add", "key", []byte("synthetic first secret"))
	key := filepath.Join(s.vaultDir, "identity.txt")
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(s.vaultDir, "secrets", "key.age")
	before := readFile(t, blob)
	for _, cmd := range []string{"add", "remove", "hydrate"} {
		if err := s.execute(cmd, "key", strings.NewReader("synthetic replacement")); err == nil {
			t.Fatalf("%s accepted a vault with ciphertext and no identity", cmd)
		}
		assertMissing(t, key)
		assertMissing(t, s.runDir)
		if !bytes.Equal(before, readFile(t, blob)) {
			t.Fatal("encrypted secret changed")
		}
	}
}

func TestGetDuringHydrationAndExclusiveLock(t *testing.T) {
	s := testStore(t)
	execute(t, s, "add", "app/key", []byte("synthetic"))
	prepareRuntime := s.prepareRuntime
	started, resume := make(chan struct{}), make(chan struct{})
	s.prepareRuntime = func(c config, w io.Writer) error {
		close(started)
		<-resume
		return prepareRuntime(c, w)
	}
	hydrated := make(chan error, 1)
	go func() { hydrated <- s.execute("hydrate", "", nil) }()
	select {
	case <-started:
	case err := <-hydrated:
		t.Fatalf("hydration exited early: %v", err)
	}
	retrieved := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		err := s.get("app/key", &out)
		if err == nil && out.String() != "synthetic" {
			err = errors.New("wrong secret")
		}
		retrieved <- err
	}()
	select {
	case err := <-retrieved:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("get blocked while hydrate held the exclusive lock")
	}
	close(resume)
	if err := <-hydrated; err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentRetrievalAndUpdates(t *testing.T) {
	s := testStore(t)
	first, second := bytes.Repeat([]byte("a"), 100000), bytes.Repeat([]byte("b"), 100000)
	const name = "app/nested/key"
	execute(t, s, "add", name, first)
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for range 40 {
				var out bytes.Buffer
				err := s.get(name, &out)
				if err != nil || (out.Len() != 0 && !bytes.Equal(out.Bytes(), first) && !bytes.Equal(out.Bytes(), second)) {
					t.Errorf("concurrent get returned inconsistent output: %v", err)
					return
				}
			}
		})
	}
	defer readers.Wait()
	for range 20 {
		execute(t, s, "add", name, second)
		execute(t, s, "remove", name, nil)
		assertMissing(t, filepath.Join(s.vaultDir, "secrets", "app"))
		execute(t, s, "add", name, first)
	}
}

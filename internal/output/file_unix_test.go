//go:build unix

package output

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestCreateFileHonorsUmask covers #119: a new results file gets 0666 less
// the umask, as os.Create would, instead of a fixed 0644.
func TestCreateFileHonorsUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "results.txt")
	f, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("www.example.com\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(true); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v under umask 077, want 0600", fi.Mode().Perm())
	}
}

// TestCreateFileFollowsSymlink covers #119: an -o path that is a symlink
// stays a symlink, and the file it points at receives the results.
func TestCreateFileFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data", "results.txt")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "results.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err := CreateFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(true); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("-o symlink was replaced (mode %v, err %v)", fi.Mode(), err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "new\n" {
		t.Fatalf("target holds %q (err %v), want the new results", data, err)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o640 {
		t.Errorf("target mode %v, want its original 0640", fi.Mode().Perm())
	}
}

// TestWriteFileNoFollowReplacesSymlink: a file the user did not name, such
// as the default resume state, replaces a symlink at its path and leaves
// the file the link points at untouched.
func TestWriteFileNoFollowReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.txt")
	if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "state.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileNoFollow(link, []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(target); string(data) != "keep\n" {
		t.Errorf("link target holds %q, want it untouched", data)
	}
	fi, err := os.Lstat(link)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("state path mode %v (err %v), want a regular file", fi.Mode(), err)
	}
	if data, _ := os.ReadFile(link); string(data) != "{}\n" {
		t.Errorf("state file holds %q, want the new state", data)
	}
}

// TestCreateFileFollowsDanglingSymlink covers #517: an -o path that is a
// symlink to a file that does not exist yet creates that file, as os.Create
// would, and stays a symlink. The link may be relative and may point at
// another link.
func TestCreateFileFollowsDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "out", "real.txt")
	middle := filepath.Join(dir, "middle.txt")
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(filepath.Join("out", "real.txt"), middle); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(middle, link); err != nil {
		t.Fatal(err)
	}
	f, err := CreateFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("www.example.com\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(true); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "www.example.com\n" {
		t.Errorf("the link's target holds %q (err %v), want the results", got, err)
	}
	for _, l := range []string{link, middle} {
		if fi, err := os.Lstat(l); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s is no longer a symlink (err %v)", l, err)
		}
	}
	noTempFiles(t, dir)
}

package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ApostolDmitry/vpner/internal/atomicfile"
	"github.com/ApostolDmitry/vpner/internal/buildinfo"
	"github.com/ApostolDmitry/vpner/internal/selfupdate"
)

const (
	updateInitScript = "/opt/etc/init.d/S95vpnerd"
	updatePkgName    = "vpnerd"
	updateStateDir   = "/opt/etc/vpner"
)

func updateCmd() *cobra.Command {
	var (
		apply      bool
		prerelease bool
		kn         bool
		withCLI    bool
		force      bool
		noBackup   bool
		repo       string
		variant    string
	)

	cmd := &cobra.Command{
		Use:               "update",
		Short:             "Check for and install vpner updates from GitHub releases",
		PersistentPreRunE: noDial,
		RunE: func(cmd *cobra.Command, args []string) error {
			pkgName, bundled, err := updatePackage(updateStateDir, variant)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Minute)
			defer cancel()

			client := &http.Client{Timeout: 60 * time.Second}
			releases, err := selfupdate.FetchReleases(ctx, client, repo)
			if err != nil {
				return err
			}
			latest, ok := selfupdate.PickLatest(releases, prerelease)
			if !ok {
				return fmt.Errorf("no releases found for %s", repo)
			}

			current := buildinfo.Version
			fmt.Printf("Current: %s\n", current)
			fmt.Printf("Latest:  %s", latest.TagName)
			if latest.Prerelease {
				fmt.Print(" (pre-release)")
			}
			fmt.Println()
			if latest.HTMLURL != "" {
				fmt.Printf("Release: %s\n", latest.HTMLURL)
			}

			if selfupdate.CompareVersions(current, latest.TagName) >= 0 && !force {
				fmt.Println("Already up to date.")
				return nil
			}

			fmt.Printf("Update available: %s -> %s\n", current, latest.TagName)
			if !apply {
				fmt.Println("Run 'vpnerctl update --apply' to download and install it.")
				return nil
			}
			return applyUpdate(ctx, client, latest, pkgName, kn, withCLI && !bundled, force, !noBackup)
		},
	}

	cmd.Flags().BoolVar(&apply, "apply", false, "download and install the update")
	cmd.Flags().BoolVar(&prerelease, "prerelease", false, "include pre-releases when picking the latest version")
	cmd.Flags().BoolVar(&kn, "kn", false, "prefer the Keenetic (_kn) package variant")
	cmd.Flags().StringVar(&variant, "variant", "", "IPK variant: plain, cli, upx, cli-upx (default: keep installed variant)")
	cmd.Flags().BoolVar(&withCLI, "cli", false, "also update a standalone vpnerctl (bundled clients update with the IPK)")
	cmd.Flags().BoolVar(&force, "force", false, "install even if already up to date")
	cmd.Flags().BoolVar(&noBackup, "no-backup", false, "skip backing up config files before installing")
	cmd.Flags().StringVar(&repo, "repo", selfupdate.DefaultRepo, "GitHub owner/repo to check")
	return cmd
}

// Older installations have no marker and use the original vpnerd_ asset.
// Never silently change variants when a release lacks the requested file.
func updatePackage(dir, variant string) (name string, bundled bool, err error) {
	if variant == "" {
		data, err := os.ReadFile(filepath.Join(dir, "ipk-variant"))
		if os.IsNotExist(err) {
			return updatePkgName, false, nil
		}
		if err != nil {
			return "", false, err
		}
		variant = strings.TrimSpace(string(data))
	}
	switch variant {
	case "plain":
		return updatePkgName, false, nil
	case "upx", "cli", "cli-upx":
		return updatePkgName + "-" + variant, strings.HasPrefix(variant, "cli"), nil
	default:
		return "", false, fmt.Errorf("unknown IPK variant %q (choose plain, cli, upx or cli-upx)", variant)
	}
}

func applyUpdate(ctx context.Context, client *http.Client, rel selfupdate.Release, pkgName string, preferKN, withCLI, force, doBackup bool) error {
	archTags := detectArchTags(ctx)
	if len(archTags) == 0 {
		return fmt.Errorf("could not detect the opkg architecture; run this on the router (needs opkg)")
	}

	asset, ok := rel.SelectIPK(pkgName, archTags, preferKN)
	if !ok {
		return fmt.Errorf("no %s .ipk for architecture %v in release %s", pkgName, archTags, rel.TagName)
	}

	if doBackup {
		dest, err := backupConfigs(updateStateDir)
		if err != nil {
			return fmt.Errorf("config backup failed (use --no-backup to skip): %w", err)
		}
		if dest == "" {
			fmt.Println("No config files to back up.")
		} else {
			fmt.Printf("Backed up configs to %s\n", dest)
		}
	}

	work, err := os.MkdirTemp("", "vpner-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	ipkPath := filepath.Join(work, "vpnerd.ipk")
	if err := downloadVerify(ctx, client, asset, ipkPath, 0600); err != nil {
		return err
	}

	fmt.Println("Installing package via opkg...")
	opkgArgs := []string{"install"}
	if force {
		opkgArgs = append(opkgArgs, "--force-reinstall")
	}
	opkgArgs = append(opkgArgs, ipkPath)
	if out, err := exec.CommandContext(ctx, "opkg", opkgArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("opkg install failed: %v\n%s", err, strings.TrimSpace(string(out)))
	}

	if withCLI {
		if err := updateCLIBinary(ctx, client, rel); err != nil {
			fmt.Printf("WARNING: vpnerctl self-update skipped: %v\n", err)
		}
	}

	restartService(ctx)
	fmt.Printf("Updated to %s. Verify with 'vpnerctl status'.\n", rel.TagName)
	return nil
}

func updateCLIBinary(ctx context.Context, client *http.Client, rel selfupdate.Release) error {
	name := "vpnerctl-linux-" + runtime.GOARCH
	asset, ok := rel.FindAsset(name)
	if !ok {
		return fmt.Errorf("release has no %s", name)
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current binary: %w", err)
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return fmt.Errorf("resolve current binary: %w", err)
	}
	// A bundled vpnerctl resolves to the running daemon, including when
	// switching to a package without a client. Never overwrite that file.
	if strings.HasPrefix(filepath.Base(self), "vpnerd") {
		return fmt.Errorf("cannot replace the shared daemon with a standalone client")
	}
	if err := downloadVerify(ctx, client, asset, self, 0755); err != nil {
		return err
	}
	fmt.Printf("Replaced %s\n", self)
	return nil
}

func backupConfigs(stateDir string) (string, error) {
	// Xray stores each profile in two JSON files and migrates older YAML
	// profiles on startup. Include both formats before installing a release.
	var files []string
	for _, subdir := range []string{"", "xray"} {
		entries, err := os.ReadDir(filepath.Join(stateDir, subdir))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		for _, entry := range entries {
			ext := filepath.Ext(entry.Name())
			if ext == ".yaml" || (subdir == "xray" && ext == ".json") {
				files = append(files, filepath.Join(subdir, entry.Name()))
			}
		}
	}
	if len(files) == 0 {
		return "", nil
	}
	dest, err := os.MkdirTemp(stateDir, "backup-"+time.Now().Format("20060102-150405")+"-*")
	if err != nil {
		return "", err
	}
	for _, rel := range files {
		if err := copyFile(filepath.Join(stateDir, rel), filepath.Join(dest, rel)); err != nil {
			os.RemoveAll(dest)
			return "", err
		}
	}
	return dest, nil
}

func copyFile(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	return atomicfile.Replace(dst, 0600, func(w io.Writer) error {
		_, err := io.Copy(w, in)
		return err
	})
}

func detectArchTags(ctx context.Context) []string {
	out, err := exec.CommandContext(ctx, "opkg", "print-architecture").Output()
	if err != nil {
		return nil
	}
	return selfupdate.ParseOpkgArchitectures(string(out))
}

func downloadVerify(ctx context.Context, client *http.Client, asset selfupdate.Asset, dest string, mode os.FileMode) error {
	fmt.Printf("Downloading %s (%s)...\n", asset.Name, humanBytes(uint64(max(0, asset.Size))))
	return atomicfile.Replace(dest, mode, func(w io.Writer) error {
		return asset.Download(ctx, client, w)
	})
}

func restartService(ctx context.Context) {
	if _, err := os.Stat(updateInitScript); err != nil {
		fmt.Printf("Start the service manually: %s start\n", updateInitScript)
		return
	}
	fmt.Println("Restarting vpnerd...")
	if out, err := exec.CommandContext(ctx, updateInitScript, "restart").CombinedOutput(); err != nil {
		fmt.Printf("WARNING: restart failed: %v\n%s\nStart it manually: %s start\n",
			err, strings.TrimSpace(string(out)), updateInitScript)
	}
}

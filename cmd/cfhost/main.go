// Command cfhost is the client entry point: it dispatches the service
// management subcommands and otherwise enters the daemon loop (the Windows
// service runtime also lands here). All behavior lives in internal/cfhost.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jnuse/cfdoh/internal/cfhost"
)

var version = "dev"

func main() {
	args := os.Args[1:]
	// "run" is the argument the installed Windows service starts the
	// executable with; treat it exactly like a bare invocation.
	if daemonInvocation(args) {
		runDaemon()
		return
	}
	dispatch(args[0])
}

// daemonInvocation reports whether the process should enter the daemon
// loop: no subcommand at all, or the service manager's "run" argument.
func daemonInvocation(args []string) bool {
	return len(args) == 0 || args[0] == "run"
}

func runDaemon() {
	cfg, err := cfhost.LoadConfig()
	if err != nil {
		exit(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	exit(cfhost.RunLoop(ctx, cfg))
}

// dispatch handles the management subcommands (it always exits).
func dispatch(name string) {
	switch name {
	case "install":
		exit(cfhost.Install())
	case "uninstall":
		exit(cfhost.Uninstall())
	case "start":
		exit(cfhost.Start())
	case "stop":
		exit(cfhost.Stop())
	case "status":
		fmt.Print(cfhost.Status())
		return
	case "reload":
		if err := cfhost.RequestReload(); err != nil {
			exit(err)
		}
		fmt.Println("cfhost: reload requested")
		return
	case "push":
		cfg, err := cfhost.LoadConfig()
		if err != nil {
			exit(err)
		}
		exit(cfhost.Push(context.Background(), cfg))
	case "--version", "-v":
		fmt.Println(version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "cfhost: unknown subcommand %q\n\n", name)
		usage()
		os.Exit(2)
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "cfhost:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func usage() {
	fmt.Print(`usage: cfhost <subcommand>

  (no args)    run the daemon loop
  run          run the daemon loop (how the installed Windows service starts it)
  push         fetch/filter addresses and push them to the configured cfdoh pools
  reload       ask the running service to reload config.json
  install      install the Windows service
  uninstall    remove the Windows service
  start        start the installed service
  stop         stop the installed service
  status       show the current addresses, last summary and next run
  --version    print the version
`)
}

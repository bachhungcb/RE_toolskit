package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

const usage = `usage:
  api                       run the HTTP server
  api user add <name>       create a user (password read from stdin)
  api user passwd <name>    reset a user's password and log out their sessions
  api user reset-mfa <name> disable MFA for a user (lost authenticator)
  api user list             list users
  api user delete <name>    delete a user`

var stdin = bufio.NewReader(os.Stdin)

func readSecret(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, _ := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b)
	}
	line, _ := stdin.ReadString('\n')
	// Piped input (e.g. from PowerShell) may carry a UTF-8 BOM and CRLF.
	return strings.TrimRight(strings.TrimPrefix(line, string([]byte{0xEF, 0xBB, 0xBF})), "\r\n")
}

func (a *App) runCLI(args []string) int {
	if len(args) < 2 || args[0] != "user" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	switch args[1] {
	case "list":
		rows, err := a.db.Query(`SELECT username, totp_enabled, datetime(created_at,'unixepoch') FROM users ORDER BY id`)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer rows.Close()
		for rows.Next() {
			var n, c string
			var mfa bool
			_ = rows.Scan(&n, &mfa, &c)
			fmt.Printf("%-24s mfa=%-5v created=%s\n", n, mfa, c)
		}
		return 0
	}
	if len(args) < 3 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	name := args[2]
	switch args[1] {
	case "add", "passwd":
		pw := readSecret("Password (min 12 chars): ")
		if err := validPassword(pw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if args[1] == "add" {
			if pw2 := readSecret("Repeat password: "); pw2 != pw && term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Fprintln(os.Stderr, "passwords do not match")
				return 1
			}
			if _, err := a.db.Exec(`INSERT INTO users(username, pw_hash, created_at) VALUES(?,?,unixepoch())`, name, hashPassword(pw)); err != nil {
				fmt.Fprintln(os.Stderr, "create failed:", err)
				return 1
			}
			fmt.Println("user created:", name)
			return 0
		}
		res, _ := a.db.Exec(`UPDATE users SET pw_hash=?, failed_logins=0, locked_until=0 WHERE username=?`, hashPassword(pw), name)
		if n, _ := res.RowsAffected(); n == 0 {
			fmt.Fprintln(os.Stderr, "no such user")
			return 1
		}
		_, _ = a.db.Exec(`DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)`, name)
		fmt.Println("password updated:", name)
	case "reset-mfa":
		res, _ := a.db.Exec(`UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=0, totp_last_step=0 WHERE username=?`, name)
		if n, _ := res.RowsAffected(); n == 0 {
			fmt.Fprintln(os.Stderr, "no such user")
			return 1
		}
		_, _ = a.db.Exec(`DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)`, name)
		fmt.Println("MFA reset:", name)
	case "delete":
		res, _ := a.db.Exec(`DELETE FROM users WHERE username=?`, name)
		if n, _ := res.RowsAffected(); n == 0 {
			fmt.Fprintln(os.Stderr, "no such user")
			return 1
		}
		fmt.Println("deleted:", name)
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	return 0
}

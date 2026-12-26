// Package migrations embeds SQL migration files so the binary can run
// forward-only migrations without external file dependencies.
package migrations

import "embed"

//go:embed *.sql
var Files embed.FS

// List returns embedded migration filenames.
func List() []string {
	entries, err := Files.ReadDir(".")
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names
}
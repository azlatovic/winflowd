// genini writes an example winflowd.ini (Windows paths) to stdout.
package main

import (
	"os"

	"winflowd/internal/config"
)

func main() {
	c := config.Default()
	c.SourceName = "PC-01"
	c.Interfaces = []string{"auto"}
	c.DataDir = `C:\ProgramData\winflowd\data`
	c.LogDir = `C:\ProgramData\winflowd\logs`
	os.Stdout.WriteString(config.Render(c))
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"

	"github.com/goccy/go-graphviz"
)

func main() {
	dot, _ := os.ReadFile(os.Args[1])
	format := os.Args[2]
	ctx := context.Background()
	g, err := graphviz.New(ctx)
	if err != nil {
		panic(err)
	}
	graph, err := graphviz.ParseBytes(dot)
	if err != nil {
		panic(err)
	}
	var buf bytes.Buffer
	if err := g.Render(ctx, graph, graphviz.Format(format), &buf); err != nil {
		panic(err)
	}
	os.WriteFile(os.Args[3], buf.Bytes(), 0644)
	fmt.Printf("%s %d %x\n", format, buf.Len(), sha256.Sum256(buf.Bytes()))
}

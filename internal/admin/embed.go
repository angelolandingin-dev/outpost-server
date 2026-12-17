package admin

import (
	"embed"
	"io/fs"
)

//go:embed ui/*
var uiEmbedFS embed.FS

// UIFS returns the embedded static admin UI filesystem rooted at index.html.
func UIFS() fs.FS {
	return uiSubFS()
}

func uiSubFS() fs.FS {
	sub, err := fs.Sub(uiEmbedFS, "ui")
	if err != nil {
		panic("admin ui embed subfs: " + err.Error())
	}
	return sub
}

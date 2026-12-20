package main

import (
	"fmt"
	"os"

	"github.com/apimgr/casman/src/server/model"
	"github.com/apimgr/casman/src/server/store"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: fixture <database-path>")
		os.Exit(2)
	}
	db, err := store.New(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	page := &model.ManPage{
		Name: "ls", Section: "1", Title: "list directory contents", Platform: "linux",
		Language: "en", SourceFormat: "groff",
		SourceRaw: `.TH LS 1
.SH NAME
ls \- list directory contents
.SH DESCRIPTION
List directory contents.`,
		ContentHTML:     `<section id="description"><h2>DESCRIPTION</h2><p>List directory contents.</p></section>`,
		ContentText:     "ls - list directory contents\nList directory contents.",
		ContentMarkdown: "# ls(1)\n\nList directory contents.",
		Synopsis:        "ls [OPTION]... [FILE]...", Description: "List information about the files.",
		SearchText: "ls list directory contents files",
	}
	if err := db.InsertManPage(page); err != nil {
		_ = db.Close()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	licensedPage := &model.ManPage{
		Name: "intro", Section: "1", Title: "introduction to Linux manual pages", Platform: "linux",
		Language: "en", SourceFormat: "groff", SourceLicense: "Linux-man-pages-copyleft",
		SourceRaw: `.\" Copyright 2007, Michael Kerrisk <mtk.manpages@gmail.com>
.\" Copyright, the authors of the Linux man-pages project
.\"
.\" SPDX-License-Identifier: Linux-man-pages-copyleft
.\"
.TH intro 1 2026-02-08 "Linux man-pages"
.SH NAME
intro \- introduction
`,
		ContentHTML:     `<section id="description"><h2>DESCRIPTION</h2><p>Linux manual introduction.</p></section>`,
		ContentText:     "intro - introduction\nLinux manual introduction.",
		ContentMarkdown: "# intro(1)\n\nLinux manual introduction.",
		Synopsis:        "intro", Description: "Introduction to Linux manual pages.",
		SearchText: "intro Linux manual pages",
	}
	if err := db.InsertManPage(licensedPage); err != nil {
		_ = db.Close()
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := db.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

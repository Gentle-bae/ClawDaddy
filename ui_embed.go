package main

import _ "embed"

// uiHTML 内嵌的界面（WebView2 渲染）。
//
//go:embed ui/index.html
var uiHTML string

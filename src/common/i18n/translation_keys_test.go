package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var templateTranslationCall = regexp.MustCompile(`{{\s*(?:t|tf|tp)\s+[^\s"]+\s+"([^"]+)"`)
var javascriptTranslationCall = regexp.MustCompile(`\btr\s*\(\s*['"]([A-Za-z0-9_.]+)['"]`)

func TestReferencedTranslationKeysExistInEnglish(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate translation key test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../../.."))
	englishKeys := make(map[string]struct{}, len(messageKeys(translations["en"])))
	for _, key := range messageKeys(translations["en"]) {
		englishKeys[key] = struct{}{}
	}
	frontendKeys := make(map[string]struct{})
	for key := range englishKeys {
		if strings.HasPrefix(key, "frontend.") {
			frontendKeys[strings.TrimPrefix(key, "frontend.")] = struct{}{}
		}
	}
	var missing []string

	checkKey := func(path, key string) {
		if _, ok := englishKeys[key]; !ok {
			missing = append(missing, filepath.ToSlash(path)+": "+key)
		}
	}
	checkFrontendKey := func(path, key string) {
		if _, ok := frontendKeys[key]; !ok {
			missing = append(missing, filepath.ToSlash(path)+": frontend."+key+" (JavaScript message)")
		}
	}

	err := filepath.WalkDir(filepath.Join(projectRoot, "src"), func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == "vendor" || strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(projectRoot, path)
		if err != nil {
			return err
		}
		switch filepath.Ext(path) {
		case ".go":
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				prefix := ""
				if translationCallName(call.Fun) {
					prefix = ""
				} else if wrapperPrefix, wrapped := translationWrapperPrefix(call.Fun); wrapped {
					prefix = wrapperPrefix
				} else {
					return true
				}
				literal, ok := call.Args[1].(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				key, err := strconv.Unquote(literal.Value)
				if err == nil {
					checkKey(relative, prefix+key)
				}
				return true
			})
		case ".html":
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, match := range templateTranslationCall.FindAllSubmatch(content, -1) {
				checkKey(relative, string(match[1]))
			}
		case ".js":
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, key := range javascriptTranslationKeys(content) {
				checkFrontendKey(relative, key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan translation references: %v", err)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("translation references missing from en.json:\n%s", strings.Join(missing, "\n"))
	}
}

func javascriptTranslationKeys(content []byte) []string {
	matches := javascriptTranslationCall.FindAllSubmatch(content, -1)
	keys := make([]string, 0, len(matches))
	for _, match := range matches {
		keys = append(keys, string(match[1]))
	}
	sort.Strings(keys)
	return keys
}

func TestJavaScriptTranslationKeyScanner(t *testing.T) {
	source := []byte(`tr('copy'); tr("bookmark_page_link", { name: 'ls' }); tr(key);`)
	got := strings.Join(javascriptTranslationKeys(source), ",")
	if want := "bookmark_page_link,copy"; got != want {
		t.Fatalf("JavaScript translation keys = %q, want %q", got, want)
	}
}

func TestJavaScriptTranslationFallbackDoesNotExposeRawKey(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate translation key test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../../.."))
	for _, target := range []struct {
		path     string
		fallback string
	}{
		{path: "src/server/static/js/app.js", fallback: "frontendMessages.translation_unavailable || ''"},
		{path: "src/server/static/js/components/search.js", fallback: "messages.translation_unavailable || ''"},
	} {
		content, err := os.ReadFile(filepath.Join(projectRoot, target.path))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(content), target.fallback) {
			t.Errorf("%s does not fall back to localized unavailable text", target.path)
		}
	}
}

func translationWrapperPrefix(expression ast.Expr) (string, bool) {
	identifier, ok := expression.(*ast.Ident)
	if !ok {
		return "", false
	}
	switch identifier.Name {
	case "guiText":
		return "cli.gui.", true
	case "tuiText":
		return "cli.interactive_tui.", true
	default:
		return "", false
	}
}

func translationCallName(expression ast.Expr) bool {
	name := ""
	switch value := expression.(type) {
	case *ast.Ident:
		name = value.Name
	case *ast.SelectorExpr:
		name = value.Sel.Name
	}
	switch name {
	case "Translate", "TranslateFormat", "TranslatePlural", "TranslatePluralFormat":
		return true
	default:
		return false
	}
}

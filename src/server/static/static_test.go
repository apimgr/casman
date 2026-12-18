package static

import (
	"bytes"
	"io"
	"io/fs"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/casapps/casman/src/common/theme"
	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
)

func TestBookmarkBundleDocumentUsesResolvedLocale(t *testing.T) {
	javascript, err := Files.ReadFile("js/pages/bookmarks.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(javascript)
	for _, expected := range []string{
		`document.documentElement.lang || 'en'`,
		`tr('bookmarks_bundle_document_title')`,
		`tr('bookmarks_bundle_document_heading')`,
		`tr('bookmarks_bundle_contents')`,
	} {
		if !strings.Contains(source, expected) {
			t.Errorf("bookmark bundle does not use localized document content %q", expected)
		}
	}
	for _, untranslated := range []string{`<html lang="en">`, `casman bookmarked pages`, `Bookmarked manual pages`, `aria-label="Contents"`} {
		if strings.Contains(source, untranslated) {
			t.Errorf("bookmark bundle retains hard-coded document content %q", untranslated)
		}
	}
}

func TestFrontendScriptsAvoidForbiddenMarkupAndPollingPatterns(t *testing.T) {
	forbidden := []string{"innerHTML", "insertAdjacentHTML", "document.write", "setInterval", "/locales/", "confirm("}
	err := fs.WalkDir(Files, "js", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".js") {
			return walkErr
		}
		javascript, err := Files.ReadFile(path)
		if err != nil {
			return err
		}
		source := string(javascript)
		for _, pattern := range forbidden {
			if strings.Contains(source, pattern) {
				t.Errorf("%s contains forbidden frontend pattern %q", path, pattern)
			}
		}
		lines := 0
		for _, line := range strings.Split(source, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "//") {
				lines++
			}
		}
		limit := 300
		if path == "js/app.js" {
			limit = 1500
		}
		if lines > limit {
			t.Errorf("%s has %d nonblank, noncomment lines; limit is %d", path, lines, limit)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCommonCSSLayerOrderAndPaletteParity(t *testing.T) {
	cssBytes, err := Files.ReadFile("css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	if !strings.HasPrefix(css, "@layer reset, tokens, base, components, pages, utilities;") {
		t.Fatal("common.css does not declare the required cascade layer order first")
	}
	for _, pair := range []struct{ name, value string }{
		{"--color-bg", theme.ThemePaletteDark.Background},
		{"--color-text", theme.ThemePaletteDark.Foreground},
		{"--color-bg-card", theme.ThemePaletteDark.Surface},
		{"--color-bg-secondary", theme.ThemePaletteDark.SurfaceAlt},
		{"--color-primary", theme.ThemePaletteDark.Primary},
		{"--color-secondary", theme.ThemePaletteDark.Secondary},
		{"--color-accent", theme.ThemePaletteDark.Accent},
		{"--color-success", theme.ThemePaletteDark.Success},
		{"--color-warning", theme.ThemePaletteDark.Warning},
		{"--color-error", theme.ThemePaletteDark.Error},
		{"--color-info", theme.ThemePaletteDark.Info},
		{"--color-border", theme.ThemePaletteDark.Border},
		{"--color-muted", theme.ThemePaletteDark.Muted},
	} {
		if !strings.Contains(css, pair.name+": "+pair.value+";") {
			t.Errorf("common.css does not map %s to the Go palette value %s", pair.name, pair.value)
		}
	}
}

func TestErrorTextAndFillContrastTokensMeetWCAGAA(t *testing.T) {
	cssBytes, err := Files.ReadFile("css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	cssText := string(cssBytes)
	for _, test := range []struct {
		name     string
		selector string
	}{
		{name: "dark", selector: ":root"},
		{name: "light", selector: "html.theme-light"},
	} {
		t.Run(test.name, func(t *testing.T) {
			block, ok := cssRuleBlock(cssText, test.selector)
			if !ok {
				t.Fatalf("CSS rule %q was not found", test.selector)
			}
			errorText := cssToken(t, block, "--color-error-text")
			errorFill := cssToken(t, block, "--color-error")
			onError := cssToken(t, block, "--color-on-error")
			for _, token := range []string{"--color-bg", "--color-bg-secondary", "--color-bg-card"} {
				background := cssToken(t, block, token)
				if ratio := cssContrastRatio(t, errorText, background); ratio < 4.5 {
					t.Errorf("error text %s on %s %s has %.2f:1 contrast, want at least 4.5:1", errorText, token, background, ratio)
				}
			}
			if ratio := cssContrastRatio(t, onError, errorFill); ratio < 4.5 {
				t.Errorf("on-error text %s on error fill %s has %.2f:1 contrast, want at least 4.5:1", onError, errorFill, ratio)
			}
		})
	}
}

func cssRuleBlock(cssText, selector string) (string, bool) {
	start := strings.Index(cssText, selector+" {")
	if start < 0 {
		return "", false
	}
	start += len(selector) + 2
	end := strings.IndexByte(cssText[start:], '}')
	if end < 0 {
		return "", false
	}
	return cssText[start : start+end], true
}

func cssToken(t *testing.T, block, token string) string {
	t.Helper()
	declaration := token + ":"
	start := strings.Index(block, declaration)
	if start < 0 {
		t.Fatalf("CSS token %s is missing", token)
	}
	start += len(declaration)
	end := strings.IndexByte(block[start:], ';')
	if end < 0 {
		t.Fatalf("CSS token %s has no terminating semicolon", token)
	}
	return strings.TrimSpace(block[start : start+end])
}

func cssContrastRatio(t *testing.T, foreground, background string) float64 {
	t.Helper()
	foregroundLuminance := cssRelativeLuminance(t, foreground)
	backgroundLuminance := cssRelativeLuminance(t, background)
	if foregroundLuminance < backgroundLuminance {
		foregroundLuminance, backgroundLuminance = backgroundLuminance, foregroundLuminance
	}
	return (foregroundLuminance + 0.05) / (backgroundLuminance + 0.05)
}

func cssRelativeLuminance(t *testing.T, color string) float64 {
	t.Helper()
	if len(color) != 7 || color[0] != '#' {
		t.Fatalf("CSS contrast color %q must use #RRGGBB", color)
	}
	channels := [3]float64{}
	for index, offset := range []int{1, 3, 5} {
		value, err := strconv.ParseUint(color[offset:offset+2], 16, 8)
		if err != nil {
			t.Fatalf("parse CSS contrast color %q: %v", color, err)
		}
		channel := float64(value) / 255
		if channel <= 0.04045 {
			channels[index] = channel / 12.92
		} else {
			channels[index] = math.Pow((channel+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*channels[0] + 0.7152*channels[1] + 0.0722*channels[2]
}

func TestEmbeddedStylesheetsParseInsideCascadeLayers(t *testing.T) {
	for _, file := range []struct {
		name  string
		first string
	}{
		{"css/common.css", "@layer reset, tokens, base, components, pages, utilities;"},
		{"css/components.css", "@layer components"},
		{"css/public.css", "@layer pages"},
	} {
		t.Run(file.name, func(t *testing.T) {
			data, err := Files.ReadFile(file.name)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(data), file.first) {
				t.Fatalf("stylesheet must begin with %q", file.first)
			}
			parser := css.NewParser(parse.NewInput(bytes.NewReader(data)), false)
			var layerStack []bool
			for {
				grammar, _, token := parser.Next()
				switch grammar {
				case css.ErrorGrammar:
					if err := parser.Err(); err != io.EOF {
						t.Fatalf("CSS parse error: %v", err)
					}
					if parser.HasParseError() {
						t.Fatalf("CSS parse error: %v", parser.Err())
					}
					return
				case css.BeginAtRuleGrammar:
					inLayer := len(layerStack) > 0 && layerStack[len(layerStack)-1]
					if strings.EqualFold(string(token), "@layer") {
						inLayer = true
					}
					layerStack = append(layerStack, inLayer)
				case css.EndAtRuleGrammar:
					if len(layerStack) > 0 {
						layerStack = layerStack[:len(layerStack)-1]
					}
				case css.BeginRulesetGrammar:
					if len(layerStack) == 0 || !layerStack[len(layerStack)-1] {
						t.Errorf("unlayered CSS ruleset begins near byte %d: %s", parser.Offset(), token)
					}
				}
			}
		})
	}
}

func TestEmbeddedStylesheetsFollowCSSArchitecture(t *testing.T) {
	classNames := documentedCSSClasses(t)
	// AI.md requires an off-screen honeypot, which cannot use the clipping utility.
	classNames["contact-honeypot"] = true
	physicalProperties := map[string]bool{
		"top": true, "right": true, "bottom": true, "left": true,
		"width": true, "height": true, "min-width": true, "max-width": true,
		"min-height": true, "max-height": true, "margin-left": true,
		"margin-right": true, "margin-top": true, "margin-bottom": true,
		"padding-left": true, "padding-right": true, "padding-top": true,
		"padding-bottom": true, "border-left": true, "border-right": true,
		"border-left-color": true, "border-right-color": true,
		"border-left-width": true, "border-right-width": true,
		"border-top": true, "border-bottom": true,
		"border-top-left-radius": true, "border-top-right-radius": true,
		"border-bottom-left-radius": true, "border-bottom-right-radius": true,
		"inset": true,
	}
	colorValue := regexp.MustCompile(`(?i)(#[0-9a-f]{3,8}\b|\b(?:rgb|rgba|hsl|hsla|color)\(|\b(?:transparent|black|white|red|blue|green|gray|grey|orange|purple|yellow)\b)`)
	dimensionValue := regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])[-+]?(?:[0-9]*\.)?[0-9]+(?:px|rem|em|vh|vw|dvh|dvw|ch|ex|%)(?:$|[^a-z0-9_-])`)
	className := regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)`)
	minWidth := regexp.MustCompile(`min-width:\s*([0-9]+)px`)
	allowedBreakpoints := map[string]bool{"640": true, "768": true, "1024": true, "1280": true}
	for _, file := range []string{"css/common.css", "css/components.css", "css/public.css"} {
		t.Run(file, func(t *testing.T) {
			data, err := Files.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			assertNamedCSSBreakpoints(t, file, data)
			parser := css.NewParser(parse.NewInput(bytes.NewReader(data)), false)
			var atRules []string
			var layers []string
			var selectors []string
			seenSelectors := map[string]bool{}
			for {
				grammar, _, token := parser.Next()
				switch grammar {
				case css.ErrorGrammar:
					if err := parser.Err(); err != io.EOF || parser.HasParseError() {
						t.Fatalf("CSS parse error: %v", parser.Err())
					}
					return
				case css.BeginAtRuleGrammar:
					atRule := strings.ToLower(strings.TrimSpace(string(token) + " " + cssParserValues(parser.Values())))
					if strings.HasPrefix(atRule, "@media") {
						if match := minWidth.FindStringSubmatch(atRule); len(match) == 2 && !allowedBreakpoints[match[1]] {
							t.Errorf("unnamed min-width breakpoint in %s: %s", file, atRule)
						}
					}
					atRules = append(atRules, atRule)
					layer := ""
					if len(layers) > 0 {
						layer = layers[len(layers)-1]
					}
					if strings.HasPrefix(atRule, "@layer") {
						layer = strings.TrimSpace(strings.TrimPrefix(atRule, "@layer"))
						if comma := strings.IndexByte(layer, ','); comma >= 0 {
							layer = layer[:comma]
						}
					}
					layers = append(layers, layer)
				case css.EndAtRuleGrammar:
					if len(atRules) > 0 {
						atRules = atRules[:len(atRules)-1]
					}
					if len(layers) > 0 {
						layers = layers[:len(layers)-1]
					}
				case css.BeginRulesetGrammar:
					selector := cssParserValues(parser.Values())
					selectors = append(selectors, selector)
					selectorKey := strings.Join(atRules, "|") + "|" + selector
					if seenSelectors[selectorKey] {
						t.Errorf("duplicate selector in the same rule context: %q", selector)
					}
					seenSelectors[selectorKey] = true
					layer := ""
					if len(layers) > 0 {
						layer = layers[len(layers)-1]
					}
					if layer == "" {
						t.Errorf("ruleset %q is not inside a cascade layer", selector)
					}
					switch file {
					case "css/components.css":
						if layer != "components" {
							t.Errorf("components.css rules must use the components layer, got %q", layer)
						}
					case "css/public.css":
						if layer != "pages" {
							t.Errorf("public.css rules must use the pages layer, got %q", layer)
						}
					case "css/common.css":
						if layer != "reset" && layer != "tokens" && layer != "base" && layer != "utilities" {
							t.Errorf("common.css rules must use reset, tokens, base, or utilities, got %q", layer)
						}
					}
					if cssHasIDSelector(selector) {
						t.Errorf("ID selector is forbidden: %q", selector)
					}
					if layer == "components" {
						for _, rule := range splitCSSSelectorList(selector) {
							if !cssInKeyframes(atRules) {
								if !cssHasClassSelector(rule) {
									t.Errorf("component selector must include a documented class: %q", rule)
								}
								if ids, classes, elements := cssSpecificity(strings.TrimSpace(rule)); ids > 0 || classes > 4 || elements > 1 {
									t.Errorf("component selector %q exceeds specificity (0,4,1)", rule)
								}
								if cssHasForeignElementDescendant(rule) {
									t.Errorf("component selector %q styles a bare element below another component", rule)
								}
							}
						}
					}
					for _, match := range className.FindAllStringSubmatch(cssSelectorClassSearchText(selector), -1) {
						class := match[1]
						if classNames[class] {
							continue
						}
						if strings.HasPrefix(class, "page-") {
							if layer != "pages" {
								t.Errorf("page hook .%s may only appear in the pages layer", class)
							}
							continue
						}
						if !cssClassDocumented(class, classNames) {
							t.Errorf("class .%s is not documented by AI.md or IDEA.md", class)
						}
					}
				case css.EndRulesetGrammar:
					if len(selectors) > 0 {
						selectors = selectors[:len(selectors)-1]
					}
				case css.DeclarationGrammar, css.CustomPropertyGrammar:
					property := strings.ToLower(string(token))
					value := cssParserValues(parser.Values())
					layer := ""
					if len(layers) > 0 {
						layer = layers[len(layers)-1]
					}
					if layer == "pages" {
						selector := ""
						if len(selectors) > 0 {
							selector = selectors[len(selectors)-1]
						}
						allowedPageProperties := map[string]bool{
							"--stack-gap": true, "--cluster-gap": true, "--grid-min": true,
							"grid-template-areas": true, "grid-area": true,
						}
						installStandaloneException := file == "css/public.css" && selector == ".install-card" &&
							strings.Contains(strings.Join(atRules, "|"), "display-mode") &&
							strings.Contains(strings.Join(atRules, "|"), "standalone") && property == "display" && value == "none"
						if !installStandaloneException && (!strings.Contains(selector, ".page-") || !allowedPageProperties[property]) {
							t.Errorf("pages layer may only set documented layout properties beneath a page hook: %s %s: %s", selector, property, value)
						}
					}
					if physicalProperties[property] {
						t.Errorf("physical property %s is forbidden", property)
					}
					if strings.Contains(strings.ToLower(value), "!important") && !cssImportantException(atRules) {
						t.Errorf("!important is only allowed in print and reduced-motion rules: %s: %s", property, value)
					}
					if layer != "tokens" {
						if colorValue.MatchString(value) && cssColorProperty(property) {
							t.Errorf("literal color is forbidden outside tokens: %s: %s", property, value)
						}
						if cssLiteralSizeProperty(property) && dimensionValue.MatchString(value) {
							t.Errorf("literal size is forbidden outside tokens: %s: %s", property, value)
						}
					}
				}
			}
		})
	}
}

func assertNamedCSSBreakpoints(t *testing.T, file string, data []byte) {
	t.Helper()
	viewportQueries := regexp.MustCompile(`(?m)^@media\s*\(\s*min-width:\s*([0-9]+)px\)`).FindAllSubmatch(data, -1)
	namedQueries := regexp.MustCompile(`(?m)^/\*\s*(sm|md|lg|xl)\s*\*/\n@media\s*\(\s*min-width:\s*([0-9]+)px\)`).FindAllSubmatch(data, -1)
	if len(viewportQueries) != len(namedQueries) {
		t.Errorf("%s has %d min-width queries but only %d directly named breakpoints", file, len(viewportQueries), len(namedQueries))
	}
	widths := map[string]int{"sm": 640, "md": 768, "lg": 1024, "xl": 1280}
	lastWidth := 0
	for _, query := range namedQueries {
		name := string(query[1])
		width, err := strconv.Atoi(string(query[2]))
		if err != nil {
			t.Errorf("%s has invalid %s breakpoint width: %v", file, name, err)
			continue
		}
		if expected := widths[name]; width != expected {
			t.Errorf("%s names %dpx query %q; want %dpx", file, width, name, expected)
		}
		if width < lastWidth {
			t.Errorf("%s viewport breakpoints are not ordered sm, md, lg, xl: %dpx follows %dpx", file, width, lastWidth)
		}
		lastWidth = width
	}
	if file == "css/components.css" {
		for _, selector := range []string{".cookie-banner-content", ".info-list", ".status-banner"} {
			if !cssContainerQueryContains(data, selector) {
				t.Errorf("components.css must adapt %s inside a container query", selector)
			}
		}
	}
}

func cssContainerQueryContains(data []byte, selector string) bool {
	containerRule := regexp.MustCompile(`@container[^\{]*\{`)
	for _, location := range containerRule.FindAllIndex(data, -1) {
		depth := 1
	containerBlock:
		for index := location[1]; index < len(data); index++ {
			switch data[index] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					if strings.Contains(string(data[location[1]:index]), selector) {
						return true
					}
					break containerBlock
				}
			}
		}
	}
	return false
}

func documentedCSSClasses(t *testing.T) map[string]bool {
	t.Helper()
	className := regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)`)
	classListName := regexp.MustCompile(`classList\.(?:add|remove|toggle)\(['"]([A-Za-z][A-Za-z0-9_-]*)`)
	documented := map[string]bool{}
	sections := map[string][]string{
		"../../../AI.md":   {"### Layout primitives", "### Utilities", "### Component catalog", "### Feature components and exempt CSS"},
		"../../../IDEA.md": {"### UI components"},
	}
	for file, headings := range sections {
		contents, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read CSS class catalog %s: %v", file, err)
		}
		for _, match := range className.FindAllStringSubmatch(string(contents), -1) {
			documented[match[1]] = true
		}
		for _, match := range classListName.FindAllStringSubmatch(string(contents), -1) {
			documented[match[1]] = true
		}
		lines := strings.Split(string(contents), "\n")
		for index, line := range lines {
			for _, heading := range headings {
				if strings.TrimSpace(line) != heading {
					continue
				}
				for _, tableLine := range lines[index+1:] {
					trimmed := strings.TrimSpace(tableLine)
					if strings.HasPrefix(trimmed, "### ") {
						break
					}
					if !strings.HasPrefix(trimmed, "|") {
						continue
					}
					for _, match := range className.FindAllStringSubmatch(trimmed, -1) {
						name := match[1]
						if name != "block" && name != "element" && name != "modifier" {
							documented[name] = true
						}
					}
				}
			}
		}
	}
	return documented
}

func cssClassDocumented(name string, documented map[string]bool) bool {
	if documented[name] {
		return true
	}
	for _, utility := range []string{"mt-", "mb-", "gap-"} {
		if strings.HasPrefix(name, utility) {
			step := strings.TrimPrefix(name, utility)
			return step == "0" || step == "1" || step == "2" || step == "3" || step == "4" || step == "6" || step == "8" && utility != "gap-"
		}
	}
	variants := map[string][]string{
		"btn":         {"primary", "secondary", "danger", "ghost", "icon", "block", "sm", "lg", "xl"},
		"input":       {"sm", "lg"},
		"toggle":      {"sm", "lg"},
		"tile":        {"sm", "lg", "xl"},
		"icon":        {"sm", "lg", "xl"},
		"form-group":  {"error", "success"},
		"badge":       {"ok", "warning", "error", "info", "neutral", "production", "development", "debug", "sm", "lg"},
		"alert":       {"info", "success", "warning", "error"},
		"toast":       {"success", "info", "warning", "error"},
		"site-banner": {"info", "warning", "error", "success"},
		"empty-state": {"lg", "xl"},
		"data-table":  {"sm"},
	}
	for block, variants := range variants {
		for _, variant := range variants {
			if name == block+"-"+variant || name == block+"--"+variant {
				return true
			}
		}
	}
	return name == "theme-dark" || name == "theme-light" || name == "theme-auto" || name == "install-card"
}

func cssInKeyframes(atRules []string) bool {
	for _, atRule := range atRules {
		if strings.Contains(atRule, "keyframes") {
			return true
		}
	}
	return false
}

func cssParserValues(tokens []css.Token) string {
	var value strings.Builder
	for _, token := range tokens {
		value.Write(token.Data)
	}
	return value.String()
}

func cssSpecificity(selector string) (ids, classes, elements int) {
	ids, classes, elements = cssSpecificityRange(selector)
	return
}

func cssSpecificityRange(selector string) (ids, classes, elements int) {
	expectType := true
	for index := 0; index < len(selector); {
		current := selector[index]
		switch {
		case current == '\\':
			index = skipCSSEscape(selector, index)
			expectType = false
		case current == '[':
			classes++
			index = skipCSSBlock(selector, index, '[', ']')
			expectType = false
		case current == '#':
			ids++
			index = skipCSSName(selector, index+1)
			expectType = false
		case current == '.':
			classes++
			index = skipCSSName(selector, index+1)
			expectType = false
		case current == ':':
			pseudoElement := index+1 < len(selector) && selector[index+1] == ':'
			nameStart := index + 1
			if pseudoElement {
				nameStart++
			}
			nameEnd := skipCSSName(selector, nameStart)
			name := strings.ToLower(selector[nameStart:nameEnd])
			if pseudoElement {
				elements++
			} else if name != "where" && name != "is" && name != "not" && name != "has" {
				classes++
			}
			index = nameEnd
			if index < len(selector) && selector[index] == '(' {
				end := skipCSSBlock(selector, index, '(', ')')
				argument := selector[index+1 : end-1]
				switch name {
				case "is", "not", "has", "where":
					if name != "where" {
						addSpecificityMax(&ids, &classes, &elements, argument)
					}
				case "nth-child", "nth-last-child":
					if selector, ok := cssNthSelectorArgument(argument); ok {
						addSpecificityMax(&ids, &classes, &elements, selector)
					}
				case "host", "host-context":
					addSpecificityMax(&ids, &classes, &elements, argument)
				case "slotted":
					addSpecificityMax(&ids, &classes, &elements, argument)
				}
				index = end
			}
			expectType = false
		case current == '>' || current == '+' || current == '~' || current == ',':
			expectType = true
			index++
		case current == '|' && index+1 < len(selector) && selector[index+1] == '|':
			expectType = true
			index += 2
		case current == '|' && expectType:
			index++
		case isCSSNameStart(current):
			end := skipCSSName(selector, index)
			if expectType {
				if end < len(selector) && selector[end] == '|' {
					elements++
					index = skipCSSName(selector, end+1)
				} else {
					elements++
					index = end
				}
			} else {
				index = end
			}
			expectType = false
		case current == '*':
			if index+1 < len(selector) && selector[index+1] == '|' {
				index += 2
				expectType = true
			} else {
				index++
				expectType = false
			}
		case current == ' ' || current == '\n' || current == '\r' || current == '\t' || current == '\f':
			expectType = true
			index++
		default:
			index++
		}
	}
	return
}

func addSpecificityMax(ids, classes, elements *int, selectorList string) {
	maxIDs, maxClasses, maxElements := 0, 0, 0
	for _, selector := range splitCSSSelectorList(selectorList) {
		candidateIDs, candidateClasses, candidateElements := cssSpecificityRange(selector)
		if candidateIDs > maxIDs || candidateIDs == maxIDs && candidateClasses > maxClasses || candidateIDs == maxIDs && candidateClasses == maxClasses && candidateElements > maxElements {
			maxIDs, maxClasses, maxElements = candidateIDs, candidateClasses, candidateElements
		}
	}
	*ids += maxIDs
	*classes += maxClasses
	*elements += maxElements
}

func cssNthSelectorArgument(argument string) (string, bool) {
	paren, square := 0, 0
	var quote byte
	for index := 0; index+2 < len(argument); index++ {
		if argument[index] == '\\' {
			index = skipCSSEscape(argument, index) - 1
			continue
		}
		if quote != 0 {
			if argument[index] == quote {
				quote = 0
			}
			continue
		}
		switch argument[index] {
		case '\'', '"':
			quote = argument[index]
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '[':
			square++
		case ']':
			if square > 0 {
				square--
			}
		case 'o', 'O':
			if paren == 0 && square == 0 && index > 0 && isCSSWhitespace(argument[index-1]) &&
				(argument[index+1] == 'f' || argument[index+1] == 'F') && isCSSWhitespace(argument[index+2]) {
				return strings.TrimSpace(argument[index+3:]), true
			}
		}
	}
	return "", false
}

func cssHasIDSelector(selector string) bool {
	for index := 0; index < len(selector); index++ {
		switch selector[index] {
		case '\\':
			index = skipCSSEscape(selector, index) - 1
		case '[':
			index = skipCSSBlock(selector, index, '[', ']') - 1
		case '#':
			return true
		}
	}
	return false
}

func cssHasClassSelector(selector string) bool {
	for index := 0; index < len(selector); index++ {
		switch selector[index] {
		case '\\':
			index = skipCSSEscape(selector, index) - 1
		case '[':
			index = skipCSSBlock(selector, index, '[', ']') - 1
		case '.':
			return true
		}
	}
	return false
}

func cssSelectorClassSearchText(selector string) string {
	var result strings.Builder
	for index := 0; index < len(selector); {
		if selector[index] == '\\' {
			next := skipCSSEscape(selector, index)
			result.WriteString(selector[index:next])
			index = next
			continue
		}
		if selector[index] == '[' {
			index = skipCSSBlock(selector, index, '[', ']')
			continue
		}
		result.WriteByte(selector[index])
		index++
	}
	return result.String()
}

func splitCSSSelectorList(selector string) []string {
	var list []string
	start, square, round := 0, 0, 0
	var quote byte
	for index := 0; index < len(selector); index++ {
		if selector[index] == '\\' {
			index = skipCSSEscape(selector, index) - 1
			continue
		}
		if quote != 0 {
			if selector[index] == quote {
				quote = 0
			}
			continue
		}
		switch selector[index] {
		case '\'', '"':
			quote = selector[index]
		case '[':
			square++
		case ']':
			if square > 0 {
				square--
			}
		case '(':
			round++
		case ')':
			if round > 0 {
				round--
			}
		case ',':
			if square == 0 && round == 0 {
				list = append(list, strings.TrimSpace(selector[start:index]))
				start = index + 1
			}
		}
	}
	return append(list, strings.TrimSpace(selector[start:]))
}

func skipCSSBlock(selector string, start int, open, close byte) int {
	depth := 0
	var quote byte
	for index := start; index < len(selector); index++ {
		if selector[index] == '\\' {
			index = skipCSSEscape(selector, index) - 1
			continue
		}
		if quote != 0 {
			if selector[index] == quote {
				quote = 0
			}
			continue
		}
		switch selector[index] {
		case '\'', '"':
			quote = selector[index]
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return index + 1
			}
		}
	}
	return len(selector)
}

func skipCSSName(selector string, start int) int {
	for index := start; index < len(selector); {
		if selector[index] == '\\' {
			index = skipCSSEscape(selector, index)
			continue
		}
		if !isCSSNameCharacter(selector[index]) {
			return index
		}
		index++
	}
	return len(selector)
}

func skipCSSEscape(selector string, index int) int {
	index++
	if index >= len(selector) {
		return index
	}
	hexStart := index
	for count := 0; count < 6 && index < len(selector) && isCSSHex(selector[index]); count++ {
		index++
	}
	if index == hexStart {
		index++
	} else if index < len(selector) && isCSSWhitespace(selector[index]) {
		index++
	}
	return index
}

func isCSSNameStart(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value == '_' || value >= 0x80
}

func isCSSNameCharacter(value byte) bool {
	return isCSSNameStart(value) || value >= '0' && value <= '9' || value == '-'
}

func isCSSWhitespace(value byte) bool {
	return value == ' ' || value == '\n' || value == '\r' || value == '\t' || value == '\f'
}

func isCSSHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func cssHasForeignElementDescendant(selector string) bool {
	componentElements := map[string]map[string]bool{
		"bookmark-tags": {"input": true},
		"code-block":    {"pre": true},
		"data-table":    {"th": true, "td": true},
		"data-table-sm": {"th": true, "td": true},
		"info-list":     {"dt": true, "dd": true},
		"manpage":       {"pre": true},
		"site-footer":   {"p": true},
		"stats-grid":    {"dd": true},
		"tldr-card":     {"pre": true},
		"toggle":        {"input": true},
	}
	parts := splitCSSCompounds(selector)
	if len(parts) == 0 {
		return false
	}
	subject := parts[len(parts)-1]
	tag := regexp.MustCompile(`^([a-z][a-z0-9-]*)`).FindStringSubmatch(subject)
	if len(tag) == 0 || strings.Contains(subject, ".") || strings.Contains(subject, "[") {
		return false
	}
	if len(parts) == 1 {
		return false
	}
	for _, ancestor := range parts[:len(parts)-1] {
		for _, match := range regexp.MustCompile(`\.([A-Za-z][A-Za-z0-9_-]*)`).FindAllStringSubmatch(ancestor, -1) {
			if componentElements[match[1]][tag[1]] {
				return false
			}
		}
	}
	return true
}

func TestCSSSelectorParserHandlesNestedSyntax(t *testing.T) {
	tests := []struct {
		selector string
		ids      int
		classes  int
		elements int
	}{
		{selector: `.button:not(.active, [data-value="#.not-a-selector"])`, classes: 2},
		{selector: `:where(#ignored, .ignored)`, classes: 0},
		{selector: `:is(.choice, #winner) > span`, ids: 1, elements: 1},
		{selector: `:nth-child(2n of .choice, #winner)`, ids: 1, classes: 1},
		{selector: `svg|a.link`, classes: 1, elements: 1},
	}
	for _, test := range tests {
		t.Run(test.selector, func(t *testing.T) {
			ids, classes, elements := cssSpecificity(test.selector)
			if ids != test.ids || classes != test.classes || elements != test.elements {
				t.Fatalf("specificity = (%d,%d,%d), want (%d,%d,%d)", ids, classes, elements, test.ids, test.classes, test.elements)
			}
		})
	}
	selectors := splitCSSSelectorList(`.one:is(.two, .three), [data-value="a,b"], .four`)
	if len(selectors) != 3 {
		t.Fatalf("selector list split into %d parts, want 3: %#v", len(selectors), selectors)
	}
	if cssHasIDSelector(`[data-value="#not-an-id"]`) || !cssHasIDSelector(`.item#actual-id`) {
		t.Fatal("ID selector detection mishandled attribute strings or an actual ID")
	}
	if cssHasClassSelector(`[data-value=".not-a-class"]`) || !cssHasClassSelector(`:is(.real, [data-value=".ignored"])`) {
		t.Fatal("class selector detection mishandled attribute strings or nested selectors")
	}
}

func TestCSSForeignElementDescendantUsesTopLevelCombinators(t *testing.T) {
	tests := []struct {
		selector string
		want     bool
	}{
		{selector: `.section-card th`, want: true},
		{selector: `.data-table th:hover`, want: false},
		{selector: `:is(.data-table, .other) > td`, want: false},
		{selector: `[data-label="a b"] .section-card dt`, want: true},
	}
	for _, test := range tests {
		if got := cssHasForeignElementDescendant(test.selector); got != test.want {
			t.Errorf("cssHasForeignElementDescendant(%q) = %t, want %t", test.selector, got, test.want)
		}
	}
}

func splitCSSCompounds(selector string) []string {
	var parts []string
	start, square, round := -1, 0, 0
	var quote byte
	appendPart := func(end int) {
		if start >= 0 {
			if part := strings.TrimSpace(selector[start:end]); part != "" {
				parts = append(parts, part)
			}
			start = -1
		}
	}
	for index := 0; index < len(selector); index++ {
		if selector[index] == '\\' {
			index = skipCSSEscape(selector, index) - 1
			continue
		}
		if quote != 0 {
			if selector[index] == quote {
				quote = 0
			}
			continue
		}
		switch selector[index] {
		case '\'', '"':
			quote = selector[index]
		case '[':
			square++
		case ']':
			if square > 0 {
				square--
			}
		case '(':
			round++
		case ')':
			if round > 0 {
				round--
			}
		case '>', '+', '~':
			if square == 0 && round == 0 {
				appendPart(index)
			}
		case '|':
			if square == 0 && round == 0 && index+1 < len(selector) && selector[index+1] == '|' {
				appendPart(index)
				index++
			}
		case ' ', '\n', '\r', '\t', '\f':
			if square == 0 && round == 0 {
				appendPart(index)
			}
		}
		if start < 0 && !isCSSWhitespace(selector[index]) && selector[index] != '>' && selector[index] != '+' && selector[index] != '~' {
			start = index
		}
	}
	appendPart(len(selector))
	return parts
}

func cssImportantException(atRules []string) bool {
	for _, atRule := range atRules {
		if strings.Contains(atRule, "print") || strings.Contains(atRule, "prefers-reduced-motion") {
			return true
		}
	}
	return false
}

func cssColorProperty(property string) bool {
	return property == "color" || strings.Contains(property, "background") || strings.Contains(property, "border") || strings.Contains(property, "outline") || property == "fill" || property == "stroke" || property == "box-shadow" || property == "text-shadow"
}

func cssLiteralSizeProperty(property string) bool {
	return strings.Contains(property, "font-size") || strings.HasPrefix(property, "margin") || strings.HasPrefix(property, "padding") || property == "gap" || property == "row-gap" || property == "column-gap" || strings.Contains(property, "border-radius")
}

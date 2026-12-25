# Translating casman

casman has two kinds of translations: interface strings in the embedded
catalogue and man pages stored in the catalog database. They have separate
formats and contribution requirements.

## Interface language catalogues

The shared interface catalogue is embedded in both the server and CLI. The
current six catalogues are English (`en`), Spanish (`es`), French (`fr`),
German (`de`), Italian (`it`), and Arabic (`ar`). Arabic uses right-to-left
layout. The locale files are in `src/common/i18n/locales/`; English is the
reference for message keys and source wording. Every human-readable interface
string in the server, client, API, Swagger/OpenAPI, GraphQL, email, and
accessibility surfaces must resolve through a translation key. Each embedded
locale is a complete supported language: its message keys must exactly match
English, and no interface is allowed to provide only partial locale support.
The test suite checks locale registration, key parity, interpolation
placeholders, plural categories, and source references.

### Locale formatting data

Each locale file includes `format.date`, `format.time`, and
`format.datetime` Go reference-time layouts, plus localized `format.am`,
`format.pm`, and ten `format.digits`. Keep these keys in every locale and use
the locale conventions for ordering, day periods, and numerals. Server-facing
timestamps use the configured `TZ` IANA timezone, defaulting to
`America/New_York`; Tor requests always use UTC to avoid revealing the
operator's timezone. Numbers, percentages, and currencies use the shared
CLDR-aware formatter. Do not bake localized digits or punctuation into message
strings.

The web interface lists languages enabled by `i18n.available_languages`.
The CLI selects its output language with `--lang`, then `defaults.lang` in
`cli.yml`; when the configured value is `auto` or unset, it checks `LC_ALL`
before `LANG`. See the
[configuration guide](configuration.md#interface-languages).

### Adding or updating a language

1. Copy `src/common/i18n/locales/en.json` to
   `src/common/i18n/locales/{lang}.json`, using a lowercase BCP 47 code such as
   `pt`, `pt-br`, or `ko`.
2. Translate every message value and fill `meta.language`, `meta.name`,
   `meta.native_name`, `meta.direction`, and `meta.version`. Translator names
   in `meta.translators` are optional.
3. Register the language in `src/common/i18n/i18n.go` with its native name,
   text direction, and required CLDR plural categories.
4. Include it in the default `i18n.available_languages` list and verify
   that Preferences exposes it.
5. Run the project test gate, including locale key, placeholder, and plural
   validation, then rebuild both binaries so their embedded catalogues match.
6. Update the language list below and the README language list. The documented
   count must equal the number of locale JSON files.

To update an existing language, change only that language's locale file and
update this page's language list or credit section only when those details
change. Do not edit `en.json` as part of a translation contribution; source
wording changes are maintained separately.

### Translation rules

- Use UTF-8 JSON with the same message-key structure and order as `en.json`,
  two-space indentation, no trailing commas, and no comments. Translate values,
  never keys.
- Keep every placeholder exactly as written, including braces and spelling.
  A placeholder may move to match the language's word order.
- Plural messages provide `other` and every CLDR category required by that
  language. An explicit `zero` category is optional for any language. English,
  Spanish, French, and German use `one` and `other`; Italian uses `one`,
  `many`, and `other`; Arabic uses `zero`, `one`, `two`, `few`, `many`, and
  `other`. `{count}` may be omitted from a category that spells out zero or
  singular text; every other placeholder must appear in every category.
- Write complete, natural phrases. Do not assemble a sentence from fragments.
  Use the neutral, concise tone of the English interface and reuse the glossary
  terms below consistently.
- Leave brand and product names, protocol names (such as API, Tor, I2P, and
  JSON), code, file names, configuration keys, URLs, literal option values,
  and license-mandated attribution text untranslated.
- Use the language's normal punctuation, quotation marks, spacing, and number
  conventions. French uses a non-breaking space before `: ; ! ?`. Number and
  currency formatting comes from the locale-aware formatter, not translated
  digits embedded in a message.
- Check the rendered interface at 320, 768, and 1280 pixels. Confirm long text
  wraps without clipping or overflow, keyboard focus remains visible, and RTL
  pages mirror correctly. Languages using scripts that may not be covered by
  the system font stack need an appropriate font-stack entry and a long
  unspaced-text wrapping check.
- Native-speaker review is welcome, but it is not a merge requirement. Human
  corrections take precedence over earlier wording.

### Glossary

| English term | Translation guidance |
|---|---|
| API | Keep `API` unchanged. |
| token | Use one consistent term for a credential; distinguish it from a physical or symbolic token where context requires. |
| paste | Describe inserting clipboard content into a field; do not translate as gluing. |
| rotate | Use the security meaning of replacing a credential or key. |
| revoke | Use the security meaning of invalidating a credential or permission. |
| preferences | Use one term for visitor-controlled display and privacy choices. |
| man page | Preserve the Unix documentation meaning; do not translate command names or section identifiers. |

### Language list and credits

There are **6 locale files**, matching the six languages listed here:

| Code | Language | Native name | Direction | Named translator credits |
|---|---|---|---|---|
| `en` | English | English | LTR | None recorded |
| `es` | Spanish | Español | LTR | None recorded |
| `fr` | French | Français | LTR | None recorded |
| `de` | German | Deutsch | LTR | None recorded |
| `it` | Italian | Italiano | LTR | None recorded |
| `ar` | Arabic | العربية | RTL | None recorded |

Add translator credits here and to that locale's `meta.translators` when the
translator supplies a name or handle for attribution.

### Validation

The locale tests run as part of `make test` inside the prescribed toolchain
container. They check locale registration and embedding, matching message-key
sets, required plural categories, non-empty text, and interpolation-variable
parity. There is no separate `make i18n-validate` target.

## Man-page translations

The page model stores a language code for each translated man page.
`/api/v1/languages` reports the language codes and row counts present in the
active database; it does not estimate coverage. The translated API route
returns only an exact stored match and responds with 404 when it is unavailable.
The browser route `/man/{lang}/{os}/{section}/{name}` renders the same exact
stored row.

Translation source projects named in `IDEA.md` include man-pages-l10n for Linux
and the FreeBSD documentation translations. Follow each source project's
license and contribution rules when preparing content.

For a translated page contribution:

1. Identify the original page, section, platform, and source version.
2. Preserve command names, option spelling, code samples, and cross-reference
   targets.
3. Include source attribution and the applicable license with contributed
   data.
4. Review rendered HTML, plain text, Markdown, and raw source where available.
5. Record source and translation provenance with the imported page.

casman does not provide a browser-based translation editor.

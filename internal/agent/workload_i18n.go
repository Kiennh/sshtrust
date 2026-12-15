package agent

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/evgcorp/sshtrust/internal/i18n"
)

// The texts of the workload commands live in their own embedded catalogs
// (workload_locales/), in the same format and with the same rules as
// internal/i18n (vi is the source, en has the same keys and placeholders, a
// missing English key falls back to Vietnamese). They are kept here so that
// the workload feature stays inside the client's own packages.
//
//go:embed workload_locales/vi.json
var workloadViCatalog []byte

//go:embed workload_locales/en.json
var workloadEnCatalog []byte

var (
	workloadOnce     sync.Once
	workloadCatalogs map[i18n.Language]map[string]string
)

func loadWorkloadCatalogs() {
	workloadOnce.Do(func() {
		workloadCatalogs = map[i18n.Language]map[string]string{
			i18n.VI: decodeWorkloadCatalog(workloadViCatalog),
			i18n.EN: decodeWorkloadCatalog(workloadEnCatalog),
		}
	})
}

func decodeWorkloadCatalog(data []byte) map[string]string {
	var c map[string]string
	if err := json.Unmarshal(data, &c); err != nil {
		panic(fmt.Sprintf("agent: invalid workload catalog: %v", err))
	}
	return c
}

// WorkloadText returns the text of key in the current language. The catalog
// text holds numbered placeholders ({0}, {1}...): each argument is substituted
// once, in a single pass, so an argument is never read as a format or fills a
// later placeholder. Arguments are data; the caller cleans them. An unknown key
// is returned as is.
func WorkloadText(key string, args ...string) string {
	loadWorkloadCatalogs()
	text := workloadCatalogs[i18n.CurrentLanguage()][key]
	if text == "" {
		text = workloadCatalogs[i18n.VI][key]
	}
	if text == "" {
		return key
	}
	if len(args) == 0 {
		return text
	}
	pairs := make([]string, 0, 2*len(args))
	for i, a := range args {
		pairs = append(pairs, "{"+strconv.Itoa(i)+"}", a)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// WorkloadCatalogKeys returns the keys of a workload catalog, for the
// synchronization test.
func WorkloadCatalogKeys(lang i18n.Language) map[string]string {
	loadWorkloadCatalogs()
	out := make(map[string]string, len(workloadCatalogs[lang]))
	for k, v := range workloadCatalogs[lang] {
		out[k] = v
	}
	return out
}

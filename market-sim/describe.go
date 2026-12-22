package main

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/openexch/tools/market-sim/oms"
)

// catalogBinding is the version of the installed-catalog binding (-markets=catalog:marketId:SYMBOL:baseId:quoteId,...):
// market-sim-catalog in the package manifest. It is raised with every change of the market table, because a build only
// runs on a catalog that equals its own table.
const catalogBinding = 2

// settingKeys holds every environment key envOr was asked for: the flags are defined before -describe is read, so by
// then it is every key this program accepts.
var settingKeys = map[string]bool{}

// description is what the package manifest is written from: the interfaces this build serves (provides) and speaks
// (requires, an inclusive [min, max] range each) and the environment keys it reads (settings, sorted).
type description struct {
	Provides map[string]int    `json:"provides"`
	Requires map[string][2]int `json:"requires"`
	Settings []string          `json:"settings"`
}

func describeBuild() description {
	settings := make([]string, 0, len(settingKeys))
	for k := range settingKeys {
		settings = append(settings, k)
	}
	sort.Strings(settings)
	return description{
		Provides: map[string]int{"market-sim-catalog": catalogBinding},
		Requires: map[string][2]int{"gateway-api": {oms.APIVersion, oms.APIVersion}},
		Settings: settings,
	}
}

func printDescribe() {
	out, err := json.Marshal(describeBuild())
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
}

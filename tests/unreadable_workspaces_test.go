package main

import (
	"os"
	"path/filepath"
	"testing"

	plugin "github.com/CodeClarityCE/plugin-php-sbom/src"
	plugin_types "github.com/CodeClarityCE/plugin-php-sbom/src/types"
	boilerplates "github.com/CodeClarityCE/utility-boilerplates"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// analyze runs the plugin on a project made of the given files and returns what is stored.
func analyze(t *testing.T, files map[string]string) (map[string]any, codeclarity.AnalysisStatus) {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	}
	analyzer := &plugin.PHPSBOMAnalyzer{}
	output, err := analyzer.AnalyzeProject(root, uuid.NewString(), nil)
	require.NoError(t, err)
	return analyzer.ConvertToMap(output), output.GetStatus()
}

func TestUnreadableWorkspacesAreReported(t *testing.T) {
	const lock = `{"packages": [], "packages-dev": []}`
	result, status := analyze(t, map[string]string{
		"composer.json":                 `{"name": "acme/root"}`,
		"composer.lock":                 lock,
		"packages/good/composer.json":   `{"name": "acme/good"}`,
		"packages/good/composer.lock":   lock,
		"packages/nolock/composer.json": `{"name": "acme/nolock"}`,
		"packages/json/composer.json":   "../shared/composer.json",
		"packages/lock/composer.json":   `{"name": "acme/lock"}`,
		"packages/lock/composer.lock":   "../shared/composer.lock",
	})

	assert.Equal(t, codeclarity.SUCCESS, status)
	assert.Equal(t, []boilerplates.SkippedFolder{
		{Path: "packages/json", Reason: "composer.json could not be read"},
		{Path: "packages/lock", Reason: "composer.lock could not be read"},
	}, result["skipped_folders"])
	names := []string{}
	for name := range result["workspaces"].(map[string]plugin_types.WorkSpace) {
		names = append(names, name)
	}
	assert.ElementsMatch(t, []string{".", "packages/good/composer.json", "packages/nolock/composer.json"}, names)
}

func TestReadableWorkspacesReportNothing(t *testing.T) {
	result, _ := analyze(t, map[string]string{
		"composer.json":               `{"name": "acme/root"}`,
		"packages/good/composer.json": `{"name": "acme/good"}`,
	})
	assert.NotContains(t, result, "skipped_folders")
}

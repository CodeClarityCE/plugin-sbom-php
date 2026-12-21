package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	plugin "github.com/CodeClarityCE/plugin-php-sbom/src"
	plugin_types "github.com/CodeClarityCE/plugin-php-sbom/src/types"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrivateReposFallbackEndsOnUnreadableComposerJSON(t *testing.T) {
	t.Setenv("ENABLE_PRIVATE_REPOS", "true")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "composer.json"), []byte("{not json"), 0o600))

	done := make(chan plugin_types.Output, 1)
	go func() { done <- plugin.Start(dir, uuid.New(), nil) }()

	select {
	case out := <-done:
		assert.Equal(t, codeclarity.FAILURE, out.AnalysisInfo.Status)
		assert.NotEmpty(t, out.AnalysisInfo.Errors, "the failure says why")
	case <-time.After(30 * time.Second):
		t.Fatal("the analysis did not end")
	}
}

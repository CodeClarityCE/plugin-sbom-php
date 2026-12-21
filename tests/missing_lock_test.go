package main

import (
	"testing"

	plugin_types "github.com/CodeClarityCE/plugin-php-sbom/src/types"
	boilerplates "github.com/CodeClarityCE/utility-boilerplates"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/stretchr/testify/assert"
)

func TestRootThatRequiresPackagesWithoutLockFails(t *testing.T) {
	_, status := analyze(t, map[string]string{
		"composer.json": `{"name": "acme/app", "require": {"php": ">=8.2", "monolog/monolog": "^3.0"}}`,
	})

	assert.Equal(t, codeclarity.FAILURE, status)
}

func TestRootWithOnlyPlatformRequirementsNeedsNoLock(t *testing.T) {
	result, status := analyze(t, map[string]string{
		"composer.json": `{"name": "acme/app", "require": {"php": ">=8.2", "ext-json": "*", "lib-curl": "*"}}`,
	})

	assert.Equal(t, codeclarity.SUCCESS, status)
	assert.NotContains(t, result, "skipped_folders")
}

func TestWorkspaceThatRequiresPackagesWithoutLockIsReported(t *testing.T) {
	const lock = `{"packages": [], "packages-dev": []}`
	result, status := analyze(t, map[string]string{
		"composer.json":                `{"name": "acme/root"}`,
		"composer.lock":                lock,
		"packages/lib/composer.json":   `{"name": "acme/lib", "require-dev": {"phpunit/phpunit": "^11"}}`,
		"packages/plain/composer.json": `{"name": "acme/plain", "require": {"php": ">=8.2"}}`,
	})

	assert.Equal(t, codeclarity.SUCCESS, status)
	assert.Equal(t, []boilerplates.SkippedFolder{
		{Path: "packages/lib", Reason: "composer.json requires packages but there is no composer.lock"},
	}, result["skipped_folders"])
	names := []string{}
	for name := range result["workspaces"].(map[string]plugin_types.WorkSpace) {
		names = append(names, name)
	}
	assert.ElementsMatch(t, []string{".", "packages/plain/composer.json"}, names)
}

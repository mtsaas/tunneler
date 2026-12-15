package main

import "github.com/mtsaas/tunneler/internal/clientauth"

// Replace private state atomically so concurrent readers see a complete file.
func writePrivateState(path string, value any) error {
	return clientauth.WritePrivateState(path, value)
}

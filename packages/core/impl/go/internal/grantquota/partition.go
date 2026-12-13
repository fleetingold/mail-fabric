// M2.4 static partition (Shape D) for the Go grant quota layer.
//
// An explicit store.kind=partitioned gives each broker index a strict share of
// a grant's limit: floor(limit/N) plus one for the first limit%N brokers. The
// shares sum to the original limit, so N brokers cannot admit more than the
// global cap; each share is <= ceil(limit/N). State is local to the broker under
// <grant-state-dir>/partitioned/, and the manifest pins broker_count/index so a
// changed identity fails closed until a new directory is used.
package grantquota

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	PartitionFormat = "mf-grant-quota-partition/1"
	PartitionDir    = "partitioned"
)

// PartitionManifest is mf-grant-quota-partition/1.
type PartitionManifest struct {
	Format      string  `json:"format"`
	BrokerCount int     `json:"broker_count"`
	BrokerIndex int     `json:"broker_index"`
	Realm       *string `json:"realm"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
}

func partitionDir(stateDir string) string {
	return filepath.Join(stateDir, PartitionDir)
}

func partitionManifestPath(stateDir string) string {
	return filepath.Join(partitionDir(stateDir), "partition.json")
}

// PartitionShare returns the broker's strict share of a grant limit.
func PartitionShare(limit int64, brokerCount, brokerIndex int) int64 {
	if limit < 1 || brokerCount < 1 || brokerIndex < 0 || brokerIndex >= brokerCount {
		return 0
	}
	base := limit / int64(brokerCount)
	remainder := limit % int64(brokerCount)
	share := base
	if int64(brokerIndex) < remainder {
		share++
	}
	return share
}

func validatePartitionManifest(manifest *PartitionManifest, config *Config) *Error {
	if manifest.Format != PartitionFormat {
		return corruptState("unsupported partition manifest format")
	}
	if manifest.BrokerCount < 1 || manifest.BrokerCount > 256 {
		return corruptState("partition manifest broker_count is invalid")
	}
	if manifest.BrokerIndex < 0 || manifest.BrokerIndex >= manifest.BrokerCount {
		return corruptState("partition manifest broker_index is invalid")
	}
	if manifest.Realm != nil && (*manifest.Realm == "" || len(*manifest.Realm) > 64) {
		return corruptState("partition manifest realm is invalid")
	}
	if !isCanonical(manifest.CreatedAt) || !isCanonical(manifest.UpdatedAt) {
		return corruptState("partition manifest timestamps are not canonical")
	}
	if config != nil && config.Partition != nil {
		if manifest.BrokerCount != config.Partition.BrokerCount || manifest.BrokerIndex != config.Partition.BrokerIndex {
			return newError("E_POLICY", "quota_partition_mismatch",
				fmt.Sprintf("partitioned store is broker %d/%d, config is %d/%d; rebasing requires a new directory",
					manifest.BrokerIndex, manifest.BrokerCount,
					config.Partition.BrokerIndex, config.Partition.BrokerCount), false, nil)
		}
	}
	return nil
}

func loadPartitionManifest(stateDir string, config *Config) (*PartitionManifest, *Error) {
	raw, err := os.ReadFile(partitionManifestPath(stateDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, unavailable("grant_quota_not_initialized", "partitioned grant quota store is not initialized",
				map[string]any{"path": partitionManifestPath(stateDir)})
		}
		return nil, unavailable("grant_quota_store_unavailable", "partition manifest cannot be read", nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var manifest PartitionManifest
	if err := decoder.Decode(&manifest); err != nil {
		return nil, corruptState("cannot parse partition manifest: " + err.Error())
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, corruptState("partition manifest has trailing data")
	}
	if err := validatePartitionManifest(&manifest, config); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func initPartitionStore(stateDir string, config *Config, realm *string, now string) (*PartitionManifest, *Error) {
	if _, err := os.Stat(partitionManifestPath(stateDir)); err == nil {
		return nil, newError("E_POLICY", "grant_quota_exists",
			"partitioned grant quota store is already initialized", false, nil)
	}
	if saveErr := Save(partitionDir(stateDir), newState(realm, now)); saveErr != nil {
		return nil, saveErr
	}
	manifest := &PartitionManifest{
		Format:      PartitionFormat,
		BrokerCount: config.Partition.BrokerCount,
		BrokerIndex: config.Partition.BrokerIndex,
		Realm:       realm,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if saveErr := atomicWriteJSON(partitionManifestPath(stateDir), manifest); saveErr != nil {
		return nil, saveErr
	}
	return manifest, nil
}

func partitionManifestMap(manifest *PartitionManifest) map[string]any {
	return map[string]any{
		"format":       manifest.Format,
		"broker_count": manifest.BrokerCount,
		"broker_index": manifest.BrokerIndex,
		"realm":        manifest.Realm,
		"created_at":   manifest.CreatedAt,
		"updated_at":   manifest.UpdatedAt,
	}
}

func partitionConfigMap(partition *PartitionConfig) map[string]any {
	return map[string]any{
		"broker_count": partition.BrokerCount,
		"broker_index": partition.BrokerIndex,
	}
}

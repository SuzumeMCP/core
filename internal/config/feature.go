package config

import "sort"

// FeatureView is the single runtime source of truth for whether an
// experimental feature is enabled. Every check of an experimental Profile,
// experimental feature or dev.* operation goes through IsEnabled.
//
// It implements the two-stage gate:
//
//   - experimental.enabled is the master switch. While it is false, every
//     individual toggle is effectively disabled even if its stored value is
//     true (the stored value is kept and inspectable via Requested /
//     RequestedFeatures).
//   - Only when the master switch is true does an individual toggle with
//     value true become effective.
//
// A FeatureView is immutable after construction, so concurrent reads are safe.
type FeatureView struct {
	master  bool
	toggles map[string]bool
}

func newFeatureView(master bool, toggles map[string]bool) *FeatureView {
	v := &FeatureView{
		master:  master,
		toggles: make(map[string]bool, len(toggles)),
	}
	for k, b := range toggles {
		v.toggles[k] = b
	}
	return v
}

// MasterEnabled reports whether experimental.enabled is true.
func (v *FeatureView) MasterEnabled() bool {
	return v != nil && v.master
}

// IsEnabled reports whether the experimental feature key is effectively
// enabled. It is false whenever the master switch is off.
func (v *FeatureView) IsEnabled(key string) bool {
	if v == nil || !v.master {
		return false
	}
	return v.toggles[key]
}

// Requested reports the stored toggle value for key, regardless of the master
// switch. It is what the settings UI shows and edits.
func (v *FeatureView) Requested(key string) bool {
	if v == nil {
		return false
	}
	return v.toggles[key]
}

// RequestedFeatures returns a copy of all stored toggles (true and false).
func (v *FeatureView) RequestedFeatures() map[string]bool {
	out := map[string]bool{}
	if v == nil {
		return out
	}
	for k, b := range v.toggles {
		out[k] = b
	}
	return out
}

// EffectiveFeatures returns the sorted names of the toggles that are
// effectively enabled (empty when the master switch is off). It maps to the
// experimental.features entry of GET /api/v0/meta, which is [] while the
// master switch is off.
func (v *FeatureView) EffectiveFeatures() []string {
	out := []string{}
	if v == nil || !v.master {
		return out
	}
	for k, b := range v.toggles {
		if b {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

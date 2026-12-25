// Copyright 2026, Pulumi Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"

	"github.com/blang/semver"

	"github.com/pulumi/pulumi/sdk/v3/go/common/apitype"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/plugin"
	"github.com/pulumi/pulumi/sdk/v3/go/common/tokens"
)

// VersionString is set via ldflags at build time using scripts/get-version.
var VersionString = "0.0.1+dev"

// analyzer implements the Analyzer interface needed to plug into Pulumi as a policy analyzer.
type analyzer struct {
	pack            *policyPack
	e               *evaler
	policyConfig    map[string]plugin.AnalyzerPolicyConfig // stored by Configure()
	configCheckOnce sync.Once                              // guards the one-time missing-config warning across concurrent Analyze calls
}

func NewAnalyzer(
	pack *policyPack,
	e *evaler,
) plugin.Analyzer {
	return &analyzer{
		pack: pack,
		e:    e,
	}
}

func (a *analyzer) Name() tokens.QName {
	return tokens.QName(a.pack.Name)
}

func (a *analyzer) Analyze(ctx context.Context, r plugin.AnalyzerResource) (plugin.AnalyzeResponse, error) {
	a.warnMissingConfig()

	var obj map[string]any
	if a.pack.InputFormat == InputFormatKubernetesAdmission {
		k8sInfo := parseK8sTypeToken(string(r.Type))
		if k8sInfo == nil {
			// Skip non-Kubernetes resources when admission format is active.
			return plugin.AnalyzeResponse{}, nil
		}
		obj = buildKubernetesAdmissionInput(r, k8sInfo)
	} else {
		obj = buildOPAInput(r)
	}

	results, err := a.e.evalPolicyPack(ctx, a.pack, obj, resourceScope, a.policyConfig)
	if err != nil {
		return plugin.AnalyzeResponse{}, err
	}

	return plugin.AnalyzeResponse{Diagnostics: buildDiagnostics(results, r.URN, a.policyConfig)}, nil
}

func (a *analyzer) AnalyzeStack(ctx context.Context, resources []plugin.AnalyzerStackResource) (plugin.AnalyzeResponse, error) {
	a.warnMissingConfig()

	// Short-circuit if no stack-level rules exist.
	hasStackRules := false
	for _, pol := range a.pack.Policies {
		if pol.Scope == stackScope {
			hasStackRules = true
			break
		}
	}
	if !hasStackRules {
		return plugin.AnalyzeResponse{}, nil
	}

	// Build the stack-level input containing all resources.
	var obj map[string]any
	if a.pack.InputFormat == InputFormatKubernetesAdmission {
		obj = buildKubernetesAdmissionStackInput(resources)
	} else {
		obj = buildStackOPAInput(resources)
	}
	results, err := a.e.evalPolicyPack(ctx, a.pack, obj, stackScope, a.policyConfig)
	if err != nil {
		return plugin.AnalyzeResponse{}, err
	}

	// Use the stack URN for stack-level diagnostics, derived from the first resource.
	var stackURN resource.URN
	if len(resources) > 0 {
		urn := resources[0].URN
		stackURN = resource.DefaultRootStackURN(urn.Stack(), urn.Project())
	}
	return plugin.AnalyzeResponse{Diagnostics: buildDiagnostics(results, stackURN, a.policyConfig)}, nil
}

func (a *analyzer) Remediate(ctx context.Context, r plugin.AnalyzerResource) (plugin.RemediateResponse, error) {
	// OPA analyzer does not support remediation
	return plugin.RemediateResponse{}, nil
}

func (a *analyzer) GetAnalyzerInfo(ctx context.Context) (plugin.AnalyzerInfo, error) {
	var policies []plugin.AnalyzerPolicyInfo
	for _, pol := range a.pack.Policies {
		var policyType plugin.AnalyzerPolicyType
		if pol.Scope == stackScope {
			policyType = plugin.AnalyzerPolicyTypeStack
		} else {
			policyType = plugin.AnalyzerPolicyTypeResource
		}

		policies = append(policies, plugin.AnalyzerPolicyInfo{
			Name:             pol.Name,
			DisplayName:      pol.DisplayName,
			Description:      pol.Description,
			Message:          pol.Message,
			EnforcementLevel: enforcementLevelToAPI(pol.Level),
			Type:             policyType,
			ConfigSchema:     pol.ConfigSchema,
		})
	}
	// No Version: the pack version comes from `version:` in PulumiPolicy.yaml, which the CLI applies to
	// both this info and every diagnostic. Reporting the plugin build version here would become the
	// published version tag (see warnMissingVersion).
	return plugin.AnalyzerInfo{
		Name:           a.pack.Name,
		DisplayName:    a.pack.DisplayName,
		Policies:       policies,
		SupportsConfig: true,
	}, nil
}

func (a *analyzer) GetPluginInfo(ctx context.Context) (plugin.PluginInfo, error) {
	version, err := semver.Parse(VersionString)
	if err != nil {
		return plugin.PluginInfo{}, err
	}
	return plugin.PluginInfo{
		Version: &version,
	}, nil
}

func (a *analyzer) Configure(ctx context.Context, policyConfig map[string]plugin.AnalyzerPolicyConfig) error {
	// Validate enforcement levels before storing.
	for name, cfg := range policyConfig {
		if cfg.EnforcementLevel != "" {
			switch cfg.EnforcementLevel {
			case apitype.Advisory, apitype.Mandatory, apitype.Disabled:
				// valid
			default:
				return fmt.Errorf("invalid enforcement level %q for policy %q", cfg.EnforcementLevel, name)
			}
		}
	}
	a.policyConfig = policyConfig
	return nil
}

// warnMissingConfig logs a one-time warning for each policy that declares a config
// schema but was not given any configuration properties. Without config, rules that
// reference data.config will silently not fire.
func (a *analyzer) warnMissingConfig() {
	a.configCheckOnce.Do(func() {
		for _, pol := range a.pack.Policies {
			if pol.ConfigSchema == nil {
				continue
			}
			if a.policyConfig != nil {
				if cfg, ok := a.policyConfig[pol.Name]; ok && len(cfg.Properties) > 0 {
					continue
				}
			}
			warnf(diagMissingConfig, "policy %q declares a config schema but no configuration was provided, so "+
				"rules referencing data.config will not fire. Fix: provide configuration for %q in your policy "+
				"pack config, or remove the config schema if it is unused.", pol.Name, pol.Name)
		}
	})
}

func (a *analyzer) Cancel(ctx context.Context) error {
	// No cancellation needed
	return nil
}

func (a *analyzer) Close() error {
	// No resources to close
	return nil
}

// buildDiagnostics translates OPA evaluation results into Pulumi analyzer diagnostics.
// For resource-level rules, urn is the individual resource's URN. For stack-level rules,
// urn is the root stack URN since violations span multiple resources.
//
// If policyConfig contains an enforcement level override for a rule, it takes precedence
// over the rule-prefix-derived level. Disabled rules are omitted from the output.
func buildDiagnostics(
	results []evalPolicyResult,
	urn resource.URN,
	policyConfig map[string]plugin.AnalyzerPolicyConfig,
) []plugin.AnalyzeDiagnostic {
	var diagnostics []plugin.AnalyzeDiagnostic
	for _, result := range results {
		level := enforcementLevelToAPI(result.level)

		// Apply enforcement level override from configuration if present.
		// Checks policy-specific config first, then the "all" pack-wide default.
		if override := configuredEnforcementLevel(policyConfig, result.rule); override != "" {
			level = override
		}

		// Skip diagnostics for disabled rules.
		if level == apitype.Disabled {
			continue
		}

		diagnostics = append(diagnostics, plugin.AnalyzeDiagnostic{
			PolicyName:       result.rule,
			PolicyPackName:   result.pack,
			Message:          result.msg,
			URN:              urn,
			EnforcementLevel: level,
		})
	}
	return diagnostics
}

// enforcementLevelToAPI converts an internal enforcementLevel to the Pulumi API type.
func enforcementLevelToAPI(level enforcementLevel) apitype.EnforcementLevel {
	switch level {
	case advisoryRule:
		return apitype.Advisory
	case disabledRule:
		return apitype.Disabled
	default:
		return apitype.Mandatory
	}
}

// buildOptionsMap constructs the options map for a resource.
func buildOptionsMap(r plugin.AnalyzerResource) map[string]any {
	return map[string]any{
		"protect":                 r.Options.Protect,
		"ignoreChanges":           r.Options.IgnoreChanges,
		"deleteBeforeReplace":     r.Options.DeleteBeforeReplace,
		"additionalSecretOutputs": propertyKeysToStrings(r.Options.AdditionalSecretOutputs),
		"aliasURNs":               aliasURNsToStrings(r.Options.AliasURNs),
		"aliases":                 aliasesToMaps(r.Options.Aliases),
		"customTimeouts": map[string]any{
			"create": r.Options.CustomTimeouts.Create,
			"update": r.Options.CustomTimeouts.Update,
			"delete": r.Options.CustomTimeouts.Delete,
		},
		"parent": string(r.Options.Parent),
	}
}

// mappableProperties converts a property map to plain Go values for Rego. Unlike
// PropertyMap.Mappable, it unwraps secrets and known outputs, so that a rule sees the
// same value whether or not it is secret. Unknown values keep their wrapped shape: they
// hold their type's zero value, which a rule must not mistake for a real one.
func mappableProperties(props resource.PropertyMap) map[string]any {
	return props.MapRepl(nil, unwrapKnownValue)
}

func unwrapKnownValue(v resource.PropertyValue) (any, bool) {
	switch {
	case v.IsSecret():
		return v.SecretValue().Element.MapRepl(nil, unwrapKnownValue), true
	case v.IsOutput() && v.OutputValue().Known:
		return v.OutputValue().Element.MapRepl(nil, unwrapKnownValue), true
	default:
		return nil, false
	}
}

// buildProviderMap constructs the provider info map for a resource.
func buildProviderMap(r plugin.AnalyzerResource) map[string]any {
	if r.Provider != nil {
		return map[string]any{
			"type":       string(r.Provider.Type),
			"name":       r.Provider.Name,
			"urn":        string(r.Provider.URN),
			"properties": mappableProperties(r.Provider.Properties),
		}
	}
	return map[string]any{}
}

// buildOPAInput constructs the input object passed to OPA policy evaluation.
// It starts with the resource metadata fields (type, urn, __name, options, provider,
// properties) and then overlays the resource's own properties on top so that Rego
// policies can access the full AnalyzerResource context.
//
// If a resource property has the same key as a metadata field, the resource property
// takes precedence for backwards compatibility. Policy authors can use the __-prefixed
// versions (__type, __urn, __name, __options, __provider, __properties/__props) to
// reliably access metadata regardless of property name collisions. The "props" key is
// a backwards-compatible alias for "properties".
func buildOPAInput(r plugin.AnalyzerResource) map[string]any {
	obj := make(map[string]any)

	// Set metadata fields first so resource properties can override them.
	obj["type"] = string(r.Type)
	obj["urn"] = string(r.URN)
	obj["name"] = r.Name
	obj["__name"] = r.Name

	opts := buildOptionsMap(r)
	obj["options"] = opts

	providerInfo := buildProviderMap(r)
	obj["provider"] = providerInfo

	// Expose the properties as a nested "properties" bag so that policies
	// can access them via input.properties.<key> without metadata key collisions.
	// "props" is a backwards-compatible alias for the same bag: authors coming from
	// the Node Policy SDK frequently reach for input.props by muscle memory, and a
	// silent miss there leaves an undefined reference — a rule that matches nothing, or
	// everything if it sits under `not`. Both point at the same map.
	propsBag := mappableProperties(r.Properties)
	obj["properties"] = propsBag
	obj["props"] = propsBag

	// Overlay resource properties so they take precedence over metadata
	// fields at the top level for backwards compatibility.
	maps.Copy(obj, propsBag)

	// Set __-prefixed metadata fields last so they are always available as a
	// collision-safe escape hatch, even if a resource property has the same name
	// as a metadata field (e.g. input.__type always returns the resource type).
	obj["__type"] = string(r.Type)
	obj["__urn"] = string(r.URN)
	// __name is already prefixed and set above; re-set it here to guarantee it
	// survives a (highly unlikely) resource property named "__name".
	obj["__name"] = r.Name
	obj["__options"] = opts
	obj["__properties"] = propsBag
	obj["__props"] = propsBag
	obj["__provider"] = providerInfo

	return obj
}

// k8sTypeInfo holds the parsed components of a Kubernetes Pulumi type token.
type k8sTypeInfo struct {
	Group   string
	Version string
	Kind    string
}

// apiVersion returns the Kubernetes apiVersion string (e.g. "apps/v1" or "v1" for core).
func (k *k8sTypeInfo) apiVersion() string {
	if k.Group == "" {
		return k.Version
	}
	return k.Group + "/" + k.Version
}

// parseK8sTypeToken extracts group, version, and kind from a Pulumi Kubernetes type token.
// Tokens have the form "kubernetes:<group>/<version>:<kind>" where the group for core
// resources is "core". Returns nil if the token is not a Kubernetes resource type.
func parseK8sTypeToken(typeToken string) *k8sTypeInfo {
	if !strings.HasPrefix(typeToken, "kubernetes:") {
		return nil
	}

	// Strip the "kubernetes:" prefix.
	rest := typeToken[len("kubernetes:"):]

	// Split into "<group>/<version>" and "<kind>".
	parts := strings.SplitN(rest, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil
	}

	kind := parts[1]
	groupVersion := parts[0]

	// Split group/version.
	gvParts := strings.SplitN(groupVersion, "/", 2)
	if len(gvParts) != 2 || gvParts[0] == "" || gvParts[1] == "" {
		return nil
	}

	group := gvParts[0]
	version := gvParts[1]

	// "core" is Pulumi's representation of the empty API group.
	if group == "core" {
		group = ""
	}

	return &k8sTypeInfo{Group: group, Version: version, Kind: kind}
}

// buildKubernetesAdmissionInput constructs an input object compatible with OPA Gatekeeper
// AdmissionReview rules. The structure mirrors what Gatekeeper passes to constraint templates:
//
//	input.review.object  — the Kubernetes resource object (properties + synthesized apiVersion/kind)
//	input.review.kind    — GVK info {group, version, kind}
//	input.review.name    — resource name from metadata
//	input.review.namespace — namespace from metadata.namespace if present
//	input.review.operation — always "CREATE" (Pulumi doesn't distinguish create/update in analyzer)
//	input._pulumi        — escape hatch for Pulumi-specific metadata
func buildKubernetesAdmissionInput(
	r plugin.AnalyzerResource,
	k8sInfo *k8sTypeInfo,
) map[string]any {
	props := mappableProperties(r.Properties)

	// Build the review object — start with the resource properties.
	reviewObject := make(map[string]any, len(props)+2)
	maps.Copy(reviewObject, props)

	// Synthesize apiVersion and kind if not already present in properties.
	if _, ok := reviewObject["apiVersion"]; !ok {
		reviewObject["apiVersion"] = k8sInfo.apiVersion()
	}
	if _, ok := reviewObject["kind"]; !ok {
		reviewObject["kind"] = k8sInfo.Kind
	}

	// Extract name and namespace from metadata if available.
	var name, namespace string
	if md, ok := reviewObject["metadata"].(map[string]any); ok {
		if n, ok := md["name"].(string); ok {
			name = n
		}
		if ns, ok := md["namespace"].(string); ok {
			namespace = ns
		}
	}
	if name == "" {
		name = r.Name
	}

	review := map[string]any{
		"object": reviewObject,
		"kind": map[string]any{
			"group":   k8sInfo.Group,
			"version": k8sInfo.Version,
			"kind":    k8sInfo.Kind,
		},
		"name":      name,
		"namespace": namespace,
		"operation": "CREATE",
	}

	// Pulumi-specific metadata escape hatch.
	pulumiMeta := map[string]any{
		"type":     string(r.Type),
		"urn":      string(r.URN),
		"name":     r.Name,
		"options":  buildOptionsMap(r),
		"provider": buildProviderMap(r),
	}

	return map[string]any{
		"review":  review,
		"_pulumi": pulumiMeta,
	}
}

// buildKubernetesAdmissionStackInput constructs the stack-level input for
// kubernetes-admission format. Non-K8s resources are filtered out.
func buildKubernetesAdmissionStackInput(resources []plugin.AnalyzerStackResource) map[string]any {
	var resourceList []map[string]any

	for _, sr := range resources {
		k8sInfo := parseK8sTypeToken(string(sr.Type))
		if k8sInfo == nil {
			continue // skip non-K8s resources
		}
		obj := buildKubernetesAdmissionInput(sr.AnalyzerResource, k8sInfo)
		resourceList = append(resourceList, obj)
	}

	if resourceList == nil {
		resourceList = make([]map[string]any, 0)
	}

	return map[string]any{
		"resources": resourceList,
	}
}

// buildStackOPAInput constructs the input object passed to OPA stack policy evaluation.
// It creates a map with a "resources" key containing an array of enriched resource objects,
// each including the resource's properties, metadata, dependencies, and property dependencies.
func buildStackOPAInput(resources []plugin.AnalyzerStackResource) map[string]any {
	resourceList := make([]map[string]any, 0)

	for _, sr := range resources {
		obj := buildOPAInput(sr.AnalyzerResource)

		// Override options.parent with the AnalyzerStackResource.Parent if non-empty,
		// as it may provide a more accurate value than Options.Parent.
		if sr.Parent != "" {
			if opts, ok := obj["options"].(map[string]any); ok {
				opts["parent"] = string(sr.Parent)
			}
		}

		// Add stack-level fields.
		if sr.Dependencies != nil {
			deps := make([]string, len(sr.Dependencies))
			for i, d := range sr.Dependencies {
				deps[i] = string(d)
			}
			obj["dependencies"] = deps
		}

		if sr.PropertyDependencies != nil {
			propDeps := make(map[string][]string)
			for k, urns := range sr.PropertyDependencies {
				strs := make([]string, len(urns))
				for i, u := range urns {
					strs[i] = string(u)
				}
				propDeps[string(k)] = strs
			}
			obj["propertyDependencies"] = propDeps
		}

		resourceList = append(resourceList, obj)
	}

	return map[string]any{
		"resources": resourceList,
	}
}

// propertyKeysToStrings converts a slice of PropertyKey to a slice of strings.
func propertyKeysToStrings(keys []resource.PropertyKey) []string {
	if keys == nil {
		return nil
	}
	result := make([]string, len(keys))
	for i, k := range keys {
		result[i] = string(k)
	}
	return result
}

// aliasURNsToStrings converts a slice of URN to a slice of strings.
func aliasURNsToStrings(urns []resource.URN) []string {
	if urns == nil {
		return nil
	}
	result := make([]string, len(urns))
	for i, u := range urns {
		result[i] = string(u)
	}
	return result
}

// aliasesToMaps converts a slice of Alias to a slice of maps for OPA consumption.
func aliasesToMaps(aliases []resource.Alias) []map[string]any {
	if aliases == nil {
		return nil
	}
	result := make([]map[string]any, len(aliases))
	for i, a := range aliases {
		result[i] = map[string]any{
			"urn":      string(a.URN),
			"name":     a.Name,
			"type":     a.Type,
			"project":  a.Project,
			"stack":    a.Stack,
			"parent":   string(a.Parent),
			"noParent": a.NoParent,
		}
	}
	return result
}

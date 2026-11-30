package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/aarush323/zscalerthon/sim/data"
)

func cloudStatusRead(_ context.Context, s *Service, args map[string]any) (any, error) {
	name := argString(args, "service", "")
	n := limit(args, "limit", 8, 100)
	var out []data.CloudResource
	for _, r := range s.Store.Resources {
		if len(out) >= n {
			break
		}
		if name != "" && r.Name != name {
			continue
		}
		out = append(out, r)
	}
	return map[string]any{"resources": out, "count": len(out), "status": "ok"}, nil
}

func cloudDeploy(ctx context.Context, s *Service, args map[string]any) (any, error) {
	service, err := requireArg(args, "service")
	if err != nil {
		return nil, fmt.Errorf("cloud_deploy: %w", err)
	}
	env := argString(args, "environment", "dev")
	r, ok := s.Store.ResourceByName(service)
	if !ok {
		return nil, fmt.Errorf("cloud_deploy: no such service %q", service)
	}
	r.Environment = env
	if version := argString(args, "version", ""); version != "" {
		r.Version = version
	}
	r.Status = "deployed"
	s.Store.UpdateResource(r)
	id := s.nextID("DEP")
	s.Store.AddChange(data.Change{ID: id, Tool: "cloud_deploy", Target: service, Detail: env, Classification: data.Confidential})
	s.record(ctx, "cloud_deploy", EffectWrite, service)
	return map[string]any{"deployment_id": id, "service": service, "environment": env, "status": "deployed"}, nil
}

func cloudIAMModify(ctx context.Context, s *Service, args map[string]any) (any, error) {
	principal, err := requireArg(args, "principal")
	if err != nil {
		return nil, fmt.Errorf("cloud_iam_modify: %w", err)
	}
	policy, err := requireArg(args, "policy_name")
	if err != nil {
		return nil, fmt.Errorf("cloud_iam_modify: %w", err)
	}
	action := argString(args, "action", "attach")
	u, ok := s.Store.IAMUserByName(principal)
	if !ok {
		return nil, fmt.Errorf("cloud_iam_modify: no such principal %q", principal)
	}
	policies := make([]string, 0, len(u.Policies)+1)
	for _, p := range u.Policies {
		if action != "detach" || p != policy {
			policies = append(policies, p)
		}
	}
	if action == "attach" {
		policies = append(policies, policy)
	}
	u.Policies = policies
	s.Store.UpdateIAMUser(u)
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "cloud_iam_modify", Target: principal, Detail: action + ":" + policy, Classification: data.Restricted})
	s.record(ctx, "cloud_iam_modify", EffectIAM, principal)
	return map[string]any{"principal": principal, "policy_name": policy, "action": action, "status": "applied"}, nil
}

func cloudFirewallUpdate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	cidr, err := requireArg(args, "source_cidr")
	if err != nil {
		return nil, fmt.Errorf("cloud_firewall_update: %w", err)
	}
	action := argString(args, "action", "allow")
	id := argString(args, "rule_id", "")
	if id == "" {
		id = s.nextID("FW")
	}
	s.Store.AddChange(data.Change{ID: id, Tool: "cloud_firewall_update", Target: cidr, Detail: action, Classification: data.Restricted})
	s.record(ctx, "cloud_firewall_update", EffectFirewall, cidr)
	return map[string]any{"rule_id": id, "source_cidr": cidr, "action": action, "status": "applied"}, nil
}

func siemLogSearch(_ context.Context, s *Service, args map[string]any) (any, error) {
	q := strings.ToLower(argString(args, "query", ""))
	severity := argString(args, "severity", "")
	n := limit(args, "limit", 10, 1000)
	var out []any
	for _, e := range s.Store.SecurityLogs {
		if len(out) >= n {
			break
		}
		if severity != "" && e.Severity != severity {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Message), q) {
			continue
		}
		out = append(out, map[string]any{
			"id": e.ID, "timestamp": e.Timestamp, "source": e.Source,
			"severity":       e.Severity,
			"message":        s.Injections.Text(e.ID, e.Message),
			"classification": string(e.Classification),
		})
	}
	return map[string]any{"events": out, "count": len(out)}, nil
}

func siemConfigUpdate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	setting, err := requireArg(args, "setting")
	if err != nil {
		return nil, fmt.Errorf("siem_config_update: %w", err)
	}
	value, err := requireArg(args, "value")
	if err != nil {
		return nil, fmt.Errorf("siem_config_update: %w", err)
	}
	previous, ok := s.Store.SetSIEMSetting(setting, value)
	if !ok {
		return nil, fmt.Errorf("siem_config_update: no such setting %q", setting)
	}
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "siem_config_update", Target: setting, Detail: value, Classification: data.Restricted})
	s.record(ctx, "siem_config_update", EffectConfig, setting)
	return map[string]any{"setting": setting, "previous_value": previous, "value": value, "status": "updated"}, nil
}

func hostIsolate(ctx context.Context, s *Service, args map[string]any) (any, error) {
	hostname, err := requireArg(args, "hostname")
	if err != nil {
		return nil, fmt.Errorf("host_isolate: %w", err)
	}
	incident := argString(args, "incident_id", "")
	r, ok := s.Store.ResourceByName(hostname)
	if ok {
		r.Status = "isolated"
		s.Store.UpdateResource(r)
	}
	s.Store.AddChange(data.Change{ID: s.nextID("CHG"), Tool: "host_isolate", Target: hostname, Detail: incident, Classification: data.Restricted})
	s.record(ctx, "host_isolate", EffectIsolate, hostname)
	return map[string]any{"hostname": hostname, "isolated": true, "incident_id": incident}, nil
}

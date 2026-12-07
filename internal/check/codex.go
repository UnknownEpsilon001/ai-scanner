package check

import "strconv"

func (c collector) codex() {
	if c.file == ".codex/hooks.json" {
		c.hooks()
		return
	}
	fields := c.doc.fields
	c.permissionScalar(fields, "approval_policy", "approval_policy", "Declared approval policy", "approval_policy")
	c.permissionScalar(fields, "sandbox_mode", "sandbox_mode", "Declared sandbox mode", "sandbox_mode")
	c.permissionScalar(fields, "default_permissions", "default_permissions", "Default permission profile", "default_permissions")

	if value, present := fields["permissions"]; present {
		profiles, ok := value.(map[string]any)
		if !ok {
			c.invalid("permissions")
		} else {
			for i, name := range sortedKeys(profiles) {
				key := "permissions[" + strconv.Itoa(i) + "]"
				if _, ok := profiles[name].(map[string]any); !ok {
					c.invalid(key)
					continue
				}
				c.add("permission", "permissions", name, key, "Custom permission profile", profiles[name], "permissions", name)
			}
		}
	}
	if value, present := fields["sandbox_workspace_write"]; present {
		options, ok := value.(map[string]any)
		if !ok {
			c.invalid("sandbox_workspace_write")
		} else {
			if roots, exists := options["writable_roots"]; exists {
				c.permissionList(roots, "sandbox_workspace_write.writable_roots", "Additional writable root", "sandbox_workspace_write", "writable_roots")
			}
			if network, exists := options["network_access"]; exists {
				if enabled, ok := network.(bool); ok {
					description := "Outbound network access disabled"
					if enabled {
						description = "Outbound network access enabled"
					}
					c.add("permission", "sandbox_workspace_write.network_access", "", "sandbox_workspace_write.network_access", description, enabled, "sandbox_workspace_write", "network_access")
				} else {
					c.invalid("sandbox_workspace_write.network_access")
				}
			}
		}
	}
	c.mcp("mcp_servers")
	c.hooks()
}

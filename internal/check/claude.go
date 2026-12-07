package check

func (c collector) claude() {
	if c.file == ".mcp.json" {
		c.mcp("mcpServers")
		return
	}
	if value, present := c.doc.fields["permissions"]; present {
		permissions, ok := value.(map[string]any)
		if !ok {
			c.invalid("permissions")
		} else {
			c.permissionScalar(permissions, "defaultMode", "permissions.defaultMode", "Declared permission mode", "permissions", "defaultMode")
			if allow, exists := permissions["allow"]; exists {
				c.permissionList(allow, "permissions.allow", "Permission allow rule", "permissions", "allow")
			}
		}
	}
	c.hooks()
}

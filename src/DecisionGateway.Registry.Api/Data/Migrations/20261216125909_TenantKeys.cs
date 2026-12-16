using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Registry.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class TenantKeys : Migration
    {
        /// <inheritdoc />
        /// <summary>P3.9: every row gets a tenant, first in each key. What exists belongs to the default tenant.</summary>
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropPrimaryKey(
                name: "PK_versions",
                table: "versions");

            migrationBuilder.DropPrimaryKey(
                name: "PK_tools",
                table: "tools");

            migrationBuilder.DropIndex(
                name: "ux_grants_live",
                table: "grants");

            migrationBuilder.DropIndex(
                name: "IX_events_EntityType_EntityId",
                table: "events");

            migrationBuilder.DropPrimaryKey(
                name: "PK_domain_lists",
                table: "domain_lists");

            migrationBuilder.DropPrimaryKey(
                name: "PK_agents",
                table: "agents");

            migrationBuilder.AddColumn<string>(
                name: "Tenant",
                table: "versions",
                type: "character varying(63)",
                maxLength: 63,
                nullable: false,
                defaultValue: "contoso");

            migrationBuilder.AddColumn<string>(
                name: "Tenant",
                table: "tools",
                type: "character varying(63)",
                maxLength: 63,
                nullable: false,
                defaultValue: "contoso");

            migrationBuilder.AddColumn<string>(
                name: "Tenant",
                table: "grants",
                type: "character varying(63)",
                maxLength: 63,
                nullable: false,
                defaultValue: "contoso");

            migrationBuilder.AddColumn<string>(
                name: "Tenant",
                table: "events",
                type: "character varying(63)",
                maxLength: 63,
                nullable: false,
                defaultValue: "contoso");

            migrationBuilder.AddColumn<string>(
                name: "Tenant",
                table: "domain_lists",
                type: "character varying(63)",
                maxLength: 63,
                nullable: false,
                defaultValue: "contoso");

            migrationBuilder.AddColumn<string>(
                name: "Tenant",
                table: "agents",
                type: "character varying(63)",
                maxLength: 63,
                nullable: false,
                defaultValue: "contoso");

            migrationBuilder.AddPrimaryKey(
                name: "PK_versions",
                table: "versions",
                columns: new[] { "Tenant", "EntityType", "EntityId", "Version" });

            migrationBuilder.AddPrimaryKey(
                name: "PK_tools",
                table: "tools",
                columns: new[] { "Tenant", "Id" });

            migrationBuilder.AddPrimaryKey(
                name: "PK_domain_lists",
                table: "domain_lists",
                columns: new[] { "Tenant", "Id" });

            migrationBuilder.AddPrimaryKey(
                name: "PK_agents",
                table: "agents",
                columns: new[] { "Tenant", "Id" });

            migrationBuilder.CreateIndex(
                name: "ux_grants_live",
                table: "grants",
                columns: new[] { "Tenant", "AgentId", "ToolId" },
                unique: true,
                filter: "\"Status\" IN ('Requested', 'Approved')");

            migrationBuilder.CreateIndex(
                name: "IX_events_Tenant_EntityType_EntityId",
                table: "events",
                columns: new[] { "Tenant", "EntityType", "EntityId" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropPrimaryKey(
                name: "PK_versions",
                table: "versions");

            migrationBuilder.DropPrimaryKey(
                name: "PK_tools",
                table: "tools");

            migrationBuilder.DropIndex(
                name: "ux_grants_live",
                table: "grants");

            migrationBuilder.DropIndex(
                name: "IX_events_Tenant_EntityType_EntityId",
                table: "events");

            migrationBuilder.DropPrimaryKey(
                name: "PK_domain_lists",
                table: "domain_lists");

            migrationBuilder.DropPrimaryKey(
                name: "PK_agents",
                table: "agents");

            migrationBuilder.DropColumn(
                name: "Tenant",
                table: "versions");

            migrationBuilder.DropColumn(
                name: "Tenant",
                table: "tools");

            migrationBuilder.DropColumn(
                name: "Tenant",
                table: "grants");

            migrationBuilder.DropColumn(
                name: "Tenant",
                table: "events");

            migrationBuilder.DropColumn(
                name: "Tenant",
                table: "domain_lists");

            migrationBuilder.DropColumn(
                name: "Tenant",
                table: "agents");

            migrationBuilder.AddPrimaryKey(
                name: "PK_versions",
                table: "versions",
                columns: new[] { "EntityType", "EntityId", "Version" });

            migrationBuilder.AddPrimaryKey(
                name: "PK_tools",
                table: "tools",
                column: "Id");

            migrationBuilder.AddPrimaryKey(
                name: "PK_domain_lists",
                table: "domain_lists",
                column: "Id");

            migrationBuilder.AddPrimaryKey(
                name: "PK_agents",
                table: "agents",
                column: "Id");

            migrationBuilder.CreateIndex(
                name: "ux_grants_live",
                table: "grants",
                columns: new[] { "AgentId", "ToolId" },
                unique: true,
                filter: "\"Status\" IN ('Requested', 'Approved')");

            migrationBuilder.CreateIndex(
                name: "IX_events_EntityType_EntityId",
                table: "events",
                columns: new[] { "EntityType", "EntityId" });
        }
    }
}

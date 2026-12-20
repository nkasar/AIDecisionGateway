using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Approvals.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class TenantAndChainInOpenCall : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_approvals_open_call",
                table: "approvals");

            migrationBuilder.CreateIndex(
                name: "ux_approvals_open_call",
                table: "approvals",
                columns: new[] { "Tenant", "Kind", "Subject", "Agent", "Actors", "Tool", "ArgumentsHash" },
                unique: true,
                filter: "\"Status\" = 'Pending'");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_approvals_open_call",
                table: "approvals");

            migrationBuilder.CreateIndex(
                name: "ux_approvals_open_call",
                table: "approvals",
                columns: new[] { "Kind", "Subject", "Agent", "Tool", "ArgumentsHash" },
                unique: true,
                filter: "\"Status\" = 'Pending'");
        }
    }
}

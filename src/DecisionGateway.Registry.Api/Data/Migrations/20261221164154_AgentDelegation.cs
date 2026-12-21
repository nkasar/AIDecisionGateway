using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Registry.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class AgentDelegation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string[]>(
                name: "DelegatesTo",
                table: "agents",
                type: "text[]",
                nullable: false,
                defaultValue: new string[0]);

            migrationBuilder.AddColumn<int>(
                name: "MaxDelegationDepth",
                table: "agents",
                type: "integer",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DelegatesTo",
                table: "agents");

            migrationBuilder.DropColumn(
                name: "MaxDelegationDepth",
                table: "agents");
        }
    }
}

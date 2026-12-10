using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Registry.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class AgentLimits : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Limits",
                table: "agents",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Limits",
                table: "agents");
        }
    }
}

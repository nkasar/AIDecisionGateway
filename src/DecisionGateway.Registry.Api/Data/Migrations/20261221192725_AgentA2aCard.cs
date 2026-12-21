using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Registry.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class AgentA2aCard : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "A2a",
                table: "agents",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "A2a",
                table: "agents");
        }
    }
}

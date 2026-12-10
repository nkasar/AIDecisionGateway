using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Registry.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class AgentDpopAndClassification : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "MaxClassification",
                table: "agents",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "RequireDpop",
                table: "agents",
                type: "boolean",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "MaxClassification",
                table: "agents");

            migrationBuilder.DropColumn(
                name: "RequireDpop",
                table: "agents");
        }
    }
}

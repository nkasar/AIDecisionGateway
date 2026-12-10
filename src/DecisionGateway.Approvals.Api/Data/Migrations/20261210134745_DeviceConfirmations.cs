using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DecisionGateway.Approvals.Api.Data.Migrations
{
    /// <inheritdoc />
    public partial class DeviceConfirmations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_approvals_open_call",
                table: "approvals");

            migrationBuilder.AddColumn<string>(
                name: "BindingMessage",
                table: "approvals",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "CibaIntervalSeconds",
                table: "approvals",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "CibaNextPollAt",
                table: "approvals",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "CibaRequestId",
                table: "approvals",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Kind",
                table: "approvals",
                type: "text",
                nullable: false,
                defaultValue: "Approval");

            migrationBuilder.AddColumn<bool>(
                name: "StepUpMet",
                table: "approvals",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.CreateIndex(
                name: "ux_approvals_open_call",
                table: "approvals",
                columns: new[] { "Kind", "Subject", "Agent", "Tool", "ArgumentsHash" },
                unique: true,
                filter: "\"Status\" = 'Pending'");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "ux_approvals_open_call",
                table: "approvals");

            migrationBuilder.DropColumn(
                name: "BindingMessage",
                table: "approvals");

            migrationBuilder.DropColumn(
                name: "CibaIntervalSeconds",
                table: "approvals");

            migrationBuilder.DropColumn(
                name: "CibaNextPollAt",
                table: "approvals");

            migrationBuilder.DropColumn(
                name: "CibaRequestId",
                table: "approvals");

            migrationBuilder.DropColumn(
                name: "Kind",
                table: "approvals");

            migrationBuilder.DropColumn(
                name: "StepUpMet",
                table: "approvals");

            migrationBuilder.CreateIndex(
                name: "ux_approvals_open_call",
                table: "approvals",
                columns: new[] { "Subject", "Agent", "Tool", "ArgumentsHash" },
                unique: true,
                filter: "\"Status\" = 'Pending'");
        }
    }
}

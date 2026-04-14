from __future__ import annotations

from prisma_cloud_mcp.server import PrismaCloudMCPServer


def main() -> None:
    server = PrismaCloudMCPServer()
    server.run()


if __name__ == "__main__":
    main()


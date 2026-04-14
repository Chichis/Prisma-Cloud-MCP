from __future__ import annotations

import asyncio

from prisma_cloud_mcp.health import HealthServer
from prisma_cloud_mcp.server import PrismaCloudMCPServer


def main() -> None:
    server = PrismaCloudMCPServer()
    health_server = HealthServer(
        host=server.settings.healthcheck_host,
        port=server.settings.healthcheck_port,
        snapshot_fn=server.health_snapshot,
    )
    health_server.start()
    try:
        server.run()
    finally:
        health_server.stop()
        asyncio.run(server.close())


if __name__ == "__main__":
    main()

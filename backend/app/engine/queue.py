"""
Asynchronous in-memory event ingestion queue.
Decouples high-throughput gRPC ingestion handlers from database persistence and rule evaluation.
"""
import asyncio
from typing import Dict, Any

class IngestionQueue:
    def __init__(self, maxsize: int = 10000):
        self.queue: asyncio.Queue = asyncio.Queue(maxsize=maxsize)

    async def put(self, event_type: str, payload: Dict[str, Any]):
        """Non-blocking put into the queue with overflow protection."""
        item = {"type": event_type, "payload": payload}
        try:
            self.queue.put_nowait(item)
        except asyncio.QueueFull:
            # If full, remove oldest to prevent memory explosion under extreme DDoS
            try:
                _ = self.queue.get_nowait()
                self.queue.task_done()
            except (asyncio.QueueEmpty, ValueError):
                pass
            self.queue.put_nowait(item)

    async def get(self) -> Dict[str, Any]:
        return await self.queue.get()

    def task_done(self):
        self.queue.task_done()

    def qsize(self) -> int:
        return self.queue.qsize()

# Global ingestion queue singleton
event_queue = IngestionQueue()

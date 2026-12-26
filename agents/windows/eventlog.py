"""Read Windows Event Log channels with pywin32."""
import win32evtlog

from agents.windows.parser import record_id


class ReadError(Exception):
    pass


class EventLogReader:
    def _query(self, channel: str, query: str, direction: int, limit: int) -> list[str]:
        try:
            results = win32evtlog.EvtQuery(
                channel, win32evtlog.EvtQueryChannelPath | direction, query)
            events: list[str] = []
            while len(events) < limit:
                handles = win32evtlog.EvtNext(results, min(limit - len(events), 50))
                if not handles:
                    break
                events.extend(
                    win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml)
                    for h in handles)
            return events
        except win32evtlog.error as error:
            raise ReadError(error.strerror) from error

    def latest(self, channel: str) -> int:
        events = self._query(channel, "*", win32evtlog.EvtQueryReverseDirection, 1)
        return (record_id(events[0]) or 0) if events else 0

    def read_after(self, channel: str, after: int, codes: tuple[int, ...],
                   limit: int) -> list[str]:
        wanted = " or ".join(f"EventID={code}" for code in codes)
        query = f"*[System[({wanted}) and EventRecordID > {int(after)}]]"
        return self._query(channel, query, win32evtlog.EvtQueryForwardDirection, limit)

import win32evtlog
import xml.etree.ElementTree as ET


class WindowsLogCollector:

    def __init__(self):
        self.log_type = "Security"
        self.allowed_event_ids = [4624, 4625, 4634, 4648]

    @staticmethod
    def get_element(parent, name):
        for element in parent.iter():
            if element.tag.split("}")[-1] == name:
                return element
        return None

    def parse_event(self, event):
        try:
            xml_data = win32evtlog.EvtRender(
                event,
                win32evtlog.EvtRenderEventXml
            )

            if isinstance(xml_data, tuple):
                xml_data = xml_data[0]

            root = ET.fromstring(xml_data)

            system = self.get_element(root, "System")
            if system is None:
                raise ValueError("System element not found")

            event_id_node = self.get_element(system, "EventID")
            record_id_node = self.get_element(system, "EventRecordID")
            computer_node = self.get_element(system, "Computer")
            time_node = self.get_element(system, "TimeCreated")

            if event_id_node is None:
                raise ValueError("Event ID not found")

            event_id = int(event_id_node.text)

            if event_id not in self.allowed_event_ids:
                return None

            event_data = {}

            for item in root.iter():
                if item.tag.split("}")[-1] == "Data":
                    name = item.attrib.get("Name")
                    if name:
                        event_data[name] = item.text or ""

            return {
                "event_id": event_id,
                "record_id": (
                    int(record_id_node.text)
                    if record_id_node is not None else None
                ),
                "source": "Microsoft-Windows-Security-Auditing",
                "time": (
                    time_node.attrib.get("SystemTime")
                    if time_node is not None else None
                ),
                "computer": (
                    computer_node.text
                    if computer_node is not None else "Unknown"
                ),
                "event_data": event_data
            }

        except Exception as error:
            print("[WARNING] Event parsing failed:", error)
            return None

    def collect_events(self):
        print("[INFO] Starting Windows Log Collector")

        collected_events = []
        query_handle = None

        query = (
            "*[System["
            "EventID=4624 or "
            "EventID=4625 or "
            "EventID=4634 or "
            "EventID=4648"
            "]]"
        )

        try:
            query_handle = win32evtlog.EvtQuery(
                self.log_type,
                win32evtlog.EvtQueryReverseDirection,
                query
            )

            while True:
                events = win32evtlog.EvtNext(query_handle, 50)

                if not events:
                    break

                for event in events:
                    parsed_event = self.parse_event(event)

                    if parsed_event is not None:
                        collected_events.append(parsed_event)

            print(
                f"[SUCCESS] Collected "
                f"{len(collected_events)} security events"
            )

            return collected_events

        except Exception as error:
            print("[ERROR] Windows Security log collection failed:", error)
            raise

        finally:
            if query_handle is not None:
                try:
                    query_handle.Close()
                except Exception as close_error:
                    print("[WARNING] Could not close event query:", close_error)
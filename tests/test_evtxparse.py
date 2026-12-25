import os
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dfirkit import evtxparse

NS = evtxparse.NS

SAMPLE = f"""<Event xmlns="{NS[1:-1]}">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-12-19T04:11:32.000Z"/>
    <Computer>WIN-DC01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">10.0.0.44</Data>
    <Data Name="LogonType">3</Data>
  </EventData>
</Event>"""


def test_data_map_extracts_named_fields():
    root = ET.fromstring(SAMPLE)
    data = evtxparse._data_map(root)
    assert data["TargetUserName"] == "administrator"
    assert data["IpAddress"] == "10.0.0.44"
    assert data["LogonType"] == "3"


def test_data_map_skips_unnamed():
    xml = f'<Event xmlns="{NS[1:-1]}"><EventData><Data>no-name</Data></EventData></Event>'
    root = ET.fromstring(xml)
    assert evtxparse._data_map(root) == {}


def test_text_helper():
    root = ET.fromstring(SAMPLE)
    sys_el = root.find(f"{NS}System")
    assert evtxparse._text(sys_el, f"{NS}EventID") == "4625"
    assert evtxparse._text(sys_el, f"{NS}Missing") is None


def test_notable_covers_high_signal_ids():
    for eid in (4624, 4625, 4698, 1102, 7045):
        assert eid in evtxparse.NOTABLE

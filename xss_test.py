# -*- coding: utf-8 -*-
#
# xss_test.py
# ---------------------------------------------------------------------------
# Created by huzaifa0x0
# ---------------------------------------------------------------------------
# Burp Suite Professional extension that passively monitors in-scope HTTP
# traffic (Proxy history) and actively tests one parameter at a time for
# *reflected* XSS using a single configurable canary payload.
#
# The extension NEVER modifies the original request that flows through Burp.
# For each in-scope response it derives test requests (one parameter injected
# at a time) and sends them through callbacks.makeHttpRequest(). If the exact,
# un-encoded payload is found in the response body, it is reported as a
# "Potential Reflected XSS".
#
# Compatibility: Burp Suite Professional, Jython 2.7 (Python 2 syntax only).
#
# Architecture (classes are separated by responsibility):
#   - Config              : all runtime settings / global state
#   - Utilities           : stateless helper functions
#   - ParameterParser     : extracts parameters from GET/POST/JSON/XML/multipart
#   - RequestBuilder      : rebuilds a request with exactly one injected param
#   - ReflectionDetector  : exact, un-encoded reflection check on the body only
#   - Logger              : timestamped logging to stdout + UI log pane
#   - ResultsTableModel   : Swing model backing the results table
#   - ExtensionUI         : the "XSS Test" suite tab (settings + table + log)
#   - Scanner             : worker-thread pool, queue, rate limiting, dedup
#   - BurpExtender        : entry point, wires everything together
# ---------------------------------------------------------------------------

import sys
import time
import json
import re
import threading
import Queue
import random
from datetime import datetime

# --- Burp API ---------------------------------------------------------------
from burp import IBurpExtender
from burp import IHttpListener
from burp import IExtensionStateListener
from burp import ITab
from burp import IParameter

# --- Java / Swing -----------------------------------------------------------
from java.io import PrintWriter, File
from java.awt import BorderLayout, GridLayout, FlowLayout, Dimension, Font, Color
from java.awt import Toolkit
from java.awt.datatransfer import StringSelection
from java.awt.event import MouseAdapter, ActionListener
from java.util import ArrayList, Comparator

from javax.swing import (JPanel, JScrollPane, JTable, JCheckBox, JTextField,
                         JLabel, JButton, JSplitPane, JTextArea, JPopupMenu,
                         JMenuItem, JFileChooser, SwingUtilities, BorderFactory,
                         JTabbedPane, ListSelectionModel, RowFilter)
from javax.swing.table import (AbstractTableModel, DefaultTableCellRenderer,
                               TableRowSorter)


# ===========================================================================
#  Config : central settings object shared by every component
# ===========================================================================
class Config(object):
    """Holds all user-configurable options and the global payload variable."""

    def __init__(self):
        # --- master switches ------------------------------------------------
        self.enabled = True            # Enable Extension
        self.enable_get = True         # Enable GET requests
        self.enable_post = True        # Enable POST requests
        self.enable_json = True        # Enable JSON body parsing
        self.enable_multipart = True   # Enable multipart/form-data parsing
        self.enable_xml = True         # Enable XML body parsing
        self.enable_logging = True     # Enable Logging
        self.highlight = True          # Highlight findings in proxy history
        self.enable_method_swap = True # test GET params as POST and vice-versa
        self.enable_path_injection = True  # inject probes into the URL path too
        self.enable_stored = True      # passively scan every page load for a
                                       # previously-injected probe (stored /
                                       # "re-visit" / edit-function reflections)

        # --- reflection probes ---------------------------------------------
        # Each selected probe is a unique canary followed by a special
        # sequence. Only the SELECTED probes are tested. Detection is an exact
        # substring match, so HTML/URL-encoded reflections do not count.
        self.check_squote = True       # test single-quote  '  reflection (blue)
        self.check_dquote = True       # test double-quote  "  reflection (green)
        self.check_angle = True        # test angle bracket <> reflection (red)
        # Custom payload: if EMPTY, the custom check is skipped entirely.
        self.custom_payload = ""

        # unique, low-collision token prefixed to the built-in probes so a bare
        # quote already present in the page cannot cause a false positive.
        self.canary = "zqx" + "".join(
            random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
            for _ in range(5))

        # --- performance ----------------------------------------------------
        self.max_threads = 5           # maximum worker threads
        self.rate_limit_ms = 100       # minimum gap between outgoing requests

        # --- static-resource extensions to always ignore --------------------
        self.ignore_extensions = [
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
            ".svg", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mp3", ".zip",
            ".pdf", ".exe"
        ]

        # response MIME types we are willing to test (everything else skipped)
        self.testable_mimes = ["HTML", "JSON", "XML", "text"]


# ===========================================================================
#  Probes : reflection-probe definitions + severity/colour mapping
# ===========================================================================
# Severity order (highest first) also decides the row colour when several
# probes reflect on the same request:
#     <>  angle brackets -> RED    (most likely exploitable)
#     "   double quote   -> GREEN
#     '   single quote   -> BLUE
#     custom payload     -> ORANGE
COLOR_RED = Color(200, 0, 0)
COLOR_GREEN = Color(0, 140, 0)
COLOR_BLUE = Color(0, 90, 200)
COLOR_ORANGE = Color(220, 120, 0)


def build_probes(config):
    """Return the list of ENABLED probe descriptors for the current settings."""
    c = config
    probes = []
    if c.check_angle:
        probes.append({"id": "angle", "label": "<>",
                       "value": c.canary + "<>", "color": COLOR_RED,
                       "hl": "red", "sev": 4})
    if c.check_dquote:
        probes.append({"id": "dquote", "label": '"',
                       "value": c.canary + '"', "color": COLOR_GREEN,
                       "hl": "green", "sev": 3})
    if c.check_squote:
        probes.append({"id": "squote", "label": "'",
                       "value": c.canary + "'", "color": COLOR_BLUE,
                       "hl": "blue", "sev": 2})
    custom = c.custom_payload.strip()
    if custom:
        probes.append({"id": "custom", "label": "custom",
                       "value": custom, "color": COLOR_ORANGE,
                       "hl": "orange", "sev": 1})
    return probes


# ===========================================================================
#  Utilities : small stateless helpers
# ===========================================================================
class Utilities(object):
    """Stateless helper functions used across the extension."""

    def __init__(self, helpers):
        self._helpers = helpers

    def now(self):
        """Return current time as HH:MM:SS."""
        return datetime.now().strftime("%H:%M:%S")

    def get_body_str(self, request, req_info):
        """Return the request body (bytes after the header block) as a string."""
        offset = req_info.getBodyOffset()
        full = self._helpers.bytesToString(request)
        return full[offset:]

    def header_value(self, req_info, name):
        """Case-insensitive lookup of a request header value ('' if absent)."""
        name = name.lower()
        for line in req_info.getHeaders():
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == name:
                    return v.strip()
        return ""

    def boundary_from_ctype(self, ctype):
        """Extract the multipart boundary token from a Content-Type header."""
        m = re.search(r'boundary=("?)([^";]+)\1', ctype)
        return m.group(2) if m else None

    def has_ignored_extension(self, url, ignore_list):
        """True if the URL path ends with one of the ignored static extensions."""
        try:
            path = url.getPath().lower()
        except Exception:
            return False
        for ext in ignore_list:
            if path.endswith(ext):
                return True
        return False

    def copy_to_clipboard(self, text):
        """Place text on the system clipboard."""
        try:
            sel = StringSelection(text)
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(sel, None)
        except Exception:
            pass


# ===========================================================================
#  ParameterParser : discover parameters (one descriptor per parameter)
# ===========================================================================
class ParameterParser(object):
    """
    Turns a request into a list of 'descriptors'. Each descriptor identifies
    exactly ONE parameter and how to inject it later. Supported kinds:
        url        -> query-string parameter (uses Burp helpers)
        body       -> x-www-form-urlencoded body parameter (uses Burp helpers)
        json       -> a string leaf inside a JSON body (path based)
        xml        -> the text of a leaf XML element (occurrence based)
        multipart  -> a multipart/form-data text field (name based)
    """

    def __init__(self, helpers, utils, config):
        self._helpers = helpers
        self._utils = utils
        self._cfg = config

    def parse(self, request, req_info, method):
        descriptors = []

        # -- URL query params (present on both GET and POST) -----------------
        # -- and urlencoded body params (POST only) via Burp's own model -----
        for p in req_info.getParameters():
            ptype = p.getType()
            name = p.getName()
            if not name:
                continue
            if ptype == IParameter.PARAM_URL:
                descriptors.append({"kind": "url", "name": name,
                                    "burp_type": IParameter.PARAM_URL})
            elif ptype == IParameter.PARAM_BODY and method == "POST":
                descriptors.append({"kind": "body", "name": name,
                                    "burp_type": IParameter.PARAM_BODY})
            # JSON / XML / multipart params reported by Burp are handled below
            # with our own parsers, so they are intentionally skipped here to
            # avoid duplicate work.

        # -- structured POST bodies -----------------------------------------
        if method == "POST":
            ctype = self._utils.header_value(req_info, "content-type").lower()
            body = self._utils.get_body_str(request, req_info)

            if "application/json" in ctype and self._cfg.enable_json:
                descriptors.extend(self._parse_json(body))
            elif "xml" in ctype and self._cfg.enable_xml:
                descriptors.extend(self._parse_xml(body))
            elif "multipart/form-data" in ctype and self._cfg.enable_multipart:
                descriptors.extend(self._parse_multipart(ctype, body))

        return descriptors

    # ---- JSON ----------------------------------------------------------
    def _parse_json(self, body):
        out = []
        try:
            obj = json.loads(body)
        except Exception:
            return out
        for path, _val in self._json_string_leaves(obj, []):
            out.append({"kind": "json", "name": self._path_name(path),
                        "path": path})
        return out

    def _json_string_leaves(self, obj, path):
        """Recursively yield (path, value) for every string leaf in JSON."""
        results = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                results.extend(self._json_string_leaves(v, path + [k]))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                results.extend(self._json_string_leaves(v, path + [i]))
        elif isinstance(obj, basestring):
            results.append((path, obj))
        return results

    def _path_name(self, path):
        return ".".join([str(p) for p in path])

    # ---- XML -----------------------------------------------------------
    XML_LEAF = re.compile(r'<([A-Za-z_][\w\.\-:]*)[^>]*>([^<>]*)</\1>')

    def _parse_xml(self, body):
        out = []
        for i, m in enumerate(self.XML_LEAF.finditer(body)):
            out.append({"kind": "xml", "name": m.group(1), "occ": i})
        return out

    # ---- multipart -----------------------------------------------------
    def _parse_multipart(self, ctype, body):
        out = []
        boundary = self._utils.boundary_from_ctype(ctype)
        if not boundary:
            return out
        try:
            delim = "--" + boundary
            for part in body.split(delim):
                head = part.split("\r\n\r\n", 1)[0]
                # only plain text fields (skip file uploads)
                if "filename=" in head:
                    continue
                m = re.search(r'name="([^"]+)"', head)
                if m:
                    out.append({"kind": "multipart", "name": m.group(1),
                                "boundary": boundary})
        except Exception:
            pass
        return out


# ===========================================================================
#  RequestBuilder : produce a new request with exactly ONE injected parameter
# ===========================================================================
class RequestBuilder(object):
    """Rebuilds a request injecting the payload into a single parameter."""

    XML_LEAF = re.compile(r'(<([A-Za-z_][\w\.\-:]*)[^>]*>)([^<>]*)(</\2>)')

    def __init__(self, helpers, utils, config):
        self._helpers = helpers
        self._utils = utils
        self._cfg = config

    def build(self, request, desc, value):
        """Return new request bytes with `value` injected into one parameter."""
        kind = desc["kind"]
        payload = value

        # --- URL / urlencoded body : use Burp's own parameter machinery -----
        if kind in ("url", "body"):
            # Values for URL/body params must be URL-encoded on the wire; the
            # server decodes them and (if vulnerable) reflects the raw value.
            encoded = self._helpers.urlEncode(payload)
            param = self._helpers.buildParameter(desc["name"], encoded,
                                                 desc["burp_type"])
            return self._helpers.updateParameter(request, param)

        # --- structured bodies : rebuild body then let Burp fix headers -----
        req_info = self._helpers.analyzeRequest(request)
        headers = req_info.getHeaders()
        body = self._utils.get_body_str(request, req_info)

        if kind == "json":
            new_body = self._inject_json(body, desc["path"], payload)
        elif kind == "xml":
            new_body = self._inject_xml(body, desc["occ"], payload)
        elif kind == "multipart":
            new_body = self._inject_multipart(body, desc["boundary"],
                                              desc["name"], payload)
        else:
            return None

        if new_body is None:
            return None
        # buildHttpMessage recalculates Content-Length automatically.
        return self._helpers.buildHttpMessage(
            headers, self._helpers.stringToBytes(new_body))

    # ---- method-swap injection (GET<->POST) ----------------------------
    def build_method_swap(self, request, desc, value):
        """
        Build a method-swapped variant of the request with `value` injected
        into ONE parameter:
            url  param (GET source)  -> POST body variant
            body param (POST source) -> GET query variant
        Only applies to url / urlencoded-body params. Returns (bytes, method)
        or (None, None) if it cannot be built.
        """
        kind = desc["kind"]
        if kind not in ("url", "body"):
            return None, None

        req_info = self._helpers.analyzeRequest(request)
        headers = [h for h in req_info.getHeaders()]
        if not headers:
            return None, None

        # request line: "METHOD /path?query HTTP/1.1"
        line_parts = headers[0].split(" ")
        if len(line_parts) < 3:
            return None, None
        version = line_parts[-1]
        target = line_parts[1]
        path = target.split("?", 1)[0]
        query = target.split("?", 1)[1] if "?" in target else ""
        body = self._utils.get_body_str(request, req_info)

        if kind == "url":
            # GET-style parameter -> POST body variant
            injected = self._inject_paramstr(query, desc["name"], value)
            if injected is None:
                return None, None
            new_headers = self._swap_headers(
                headers, "POST " + path + " " + version,
                content_type="application/x-www-form-urlencoded", want_body=True)
            req = self._helpers.buildHttpMessage(
                self._to_jlist(new_headers),
                self._helpers.stringToBytes(injected))
            return req, "POST"
        else:
            # POST urlencoded body parameter -> GET query variant
            injected = self._inject_paramstr(body, desc["name"], value)
            if injected is None:
                return None, None
            new_line = "GET " + path + "?" + injected + " " + version
            new_headers = self._swap_headers(
                headers, new_line, content_type=None, want_body=False)
            req = self._helpers.buildHttpMessage(
                self._to_jlist(new_headers), self._helpers.stringToBytes(""))
            return req, "GET"

    # ---- path injection (test a "different endpoint") ------------------
    def build_path(self, request, value):
        """
        Append `value` (URL-encoded) as a new trailing path segment, e.g.
            /user/login/      ->  /user/login/<value>
        so reflections in path-echoing pages (404s, breadcrumbs, etc.) are
        caught. Method and body are preserved.
        """
        req_info = self._helpers.analyzeRequest(request)
        headers = [h for h in req_info.getHeaders()]
        if not headers:
            return None
        parts = headers[0].split(" ")
        if len(parts) < 3:
            return None
        method, target, version = parts[0], parts[1], parts[-1]
        path = target.split("?", 1)[0]
        query = ("?" + target.split("?", 1)[1]) if "?" in target else ""
        segment = self._helpers.urlEncode(value)
        new_path = (path.rstrip("/") + "/" + segment)
        new_line = method + " " + new_path + query + " " + version
        new_headers = [new_line] + list(headers[1:])
        body = self._utils.get_body_str(request, req_info)
        return self._helpers.buildHttpMessage(
            self._to_jlist(new_headers), self._helpers.stringToBytes(body))

    def _inject_paramstr(self, param_string, target, value):
        """Replace target=... value with the URL-encoded `value` in a=b&c=d."""
        if param_string is None:
            return None
        encoded = self._helpers.urlEncode(value)
        out, found = [], False
        for pair in param_string.split("&"):
            if pair == "":
                continue
            if "=" in pair:
                k, v = pair.split("=", 1)
            else:
                k, v = pair, ""
            if k == target and not found:
                v = encoded
                found = True
            out.append(k + "=" + v)
        if not found:
            return None
        return "&".join(out)

    def _swap_headers(self, headers, new_request_line, content_type, want_body):
        """Rebuild header list with a new request line; drop stale CT/CL headers."""
        out = [new_request_line]
        for h in headers[1:]:
            low = h.lower()
            if low.startswith("content-type:") or low.startswith("content-length:"):
                continue
            out.append(h)
        if want_body and content_type:
            out.append("Content-Type: " + content_type)
        return out

    def _to_jlist(self, items):
        """Convert a Python list of strings into a java.util.List for Burp."""
        jl = ArrayList()
        for it in items:
            jl.add(it)
        return jl

    # ---- JSON injection ------------------------------------------------
    def _inject_json(self, body, path, payload):
        try:
            obj = json.loads(body)          # fresh parse => base stays intact
            cur = obj
            for key in path[:-1]:
                cur = cur[key]
            cur[path[-1]] = payload
            return json.dumps(obj)
        except Exception:
            return None

    # ---- XML injection -------------------------------------------------
    def _inject_xml(self, body, occ, payload):
        counter = [0]

        def repl(m):
            idx = counter[0]
            counter[0] += 1
            if idx == occ:
                return m.group(1) + payload + m.group(4)
            return m.group(0)

        try:
            return self.XML_LEAF.sub(repl, body)
        except Exception:
            return None

    # ---- multipart injection -------------------------------------------
    def _inject_multipart(self, body, boundary, target, payload):
        try:
            delim = "--" + boundary
            parts = body.split(delim)
            rebuilt = []
            for part in parts:
                head_body = part.split("\r\n\r\n", 1)
                m = re.search(r'name="([^"]+)"', head_body[0])
                if (m and m.group(1) == target and len(head_body) == 2
                        and "filename=" not in head_body[0]):
                    rebuilt.append(head_body[0] + "\r\n\r\n" + payload + "\r\n")
                else:
                    rebuilt.append(part)
            return delim.join(rebuilt)
        except Exception:
            return None


# ===========================================================================
#  ReflectionDetector : exact, un-encoded reflection check (body only)
# ===========================================================================
class ReflectionDetector(object):
    """
    Reports a reflection ONLY when the exact payload string is present,
    un-encoded, inside the response body. Because we do a literal substring
    search, HTML-encoded (&lt; &gt; &quot;), URL-encoded (%3C ...), partial,
    or case-changed reflections will NOT match -> strong false-positive control.
    """

    def __init__(self, helpers, config):
        self._helpers = helpers
        self._cfg = config

    def analyze(self, response, marker):
        """Return dict: reflected(bool), status(int), length(int) for `marker`."""
        result = {"reflected": False, "status": 0, "length": 0}
        if response is None:
            return result

        resp_info = self._helpers.analyzeResponse(response)
        offset = resp_info.getBodyOffset()
        result["status"] = resp_info.getStatusCode()
        result["length"] = len(response) - offset

        full = self._helpers.bytesToString(response)
        body = full[offset:]                       # search the BODY only
        result["reflected"] = marker in body
        return result

    def body_str(self, response):
        """Return the response BODY as a string (headers excluded)."""
        if response is None:
            return ""
        offset = self._helpers.analyzeResponse(response).getBodyOffset()
        return self._helpers.bytesToString(response)[offset:]


# ===========================================================================
#  Logger : timestamped output to stdout (Extensions Output tab) + UI pane
# ===========================================================================
class Logger(object):

    def __init__(self, stdout_writer, config):
        self._out = stdout_writer
        self._cfg = config
        self._ui = None          # set later by the UI

    def attach_ui(self, ui):
        self._ui = ui

    def _emit(self, text):
        try:
            self._out.println(text)
        except Exception:
            pass
        if self._ui is not None:
            self._ui.append_log(text)

    def log_finding(self, ts, method, url, param, probe, status, length, reflected):
        if not self._cfg.enable_logging:
            return
        line = ("[%s] %s %s | Where: %s | Probe: %s | Reflection: %s "
                "| Status: %s | Length: %s") % (
                    ts, method, url, param, probe,
                    "YES" if reflected else "NO", status, length)
        self._emit(line)

    def info(self, text):
        self._emit("[*] " + text)

    def error(self, where, exc_info=None):
        msg = "[!] Error in %s: %s" % (where, exc_info[1] if exc_info else "?")
        self._emit(msg)


# ===========================================================================
#  ResultsTableModel : Swing table model backing the results table
# ===========================================================================
class ResultRow(object):
    """One finding/test row plus everything needed for Repeater/Intruder."""

    def __init__(self, time_s, method, url, param, status, reflection,
                 length, request, response, host, port, https):
        self.time = time_s
        self.method = method
        self.url = url
        self.param = param
        self.status = status
        self.reflection = reflection      # display text of reflected probes
        self.length = length
        self.request = request            # PoC request bytes (or original)
        self.response = response          # response bytes
        self.host = host
        self.port = port
        self.https = https
        # --- live-monitor bookkeeping --------------------------------------
        self.rid = None                   # unique id assigned by the Scanner
        self.model_index = None           # row index once added to the table
        self.reflected = []               # list of probe dicts that reflected
        self.color_val = None             # java Color for the row (None = plain)
        self.highlight_name = None        # Burp proxy highlight colour name

    def has_reflection(self):
        return bool(self.reflected)

    def add_reflection(self, probe):
        """Record a reflected probe and recompute the row colour/label."""
        if probe["id"] not in [p["id"] for p in self.reflected]:
            self.reflected.append(probe)
        self._recompute()

    def _recompute(self):
        if self.reflected:
            best = max(self.reflected, key=lambda p: p["sev"])
            self.color_val = best["color"]
            self.highlight_name = best["hl"]
            labels = []
            for p in sorted(self.reflected, key=lambda x: -x["sev"]):
                if p["label"] not in labels:
                    labels.append(p["label"])
            self.reflection = " ".join(labels)
        else:
            self.color_val = None
            self.highlight_name = None
            self.reflection = "NO"


class ResultsTableModel(AbstractTableModel):

    COLUMNS = ["Time", "Method", "URL", "Parameter", "Status",
               "Reflection", "Length"]

    def __init__(self):
        self._rows = []

    # --- AbstractTableModel contract ------------------------------------
    def getRowCount(self):
        return len(self._rows)

    def getColumnCount(self):
        return len(self.COLUMNS)

    def getColumnName(self, col):
        return self.COLUMNS[col]

    def getValueAt(self, row, col):
        r = self._rows[row]
        return [r.time, r.method, r.url, r.param, str(r.status),
                r.reflection, str(r.length)][col]

    def isCellEditable(self, row, col):
        return False

    # --- helpers --------------------------------------------------------
    def add_row(self, result_row):
        self._rows.append(result_row)
        idx = len(self._rows) - 1
        result_row.model_index = idx           # remember where this row lives
        self.fireTableRowsInserted(idx, idx)

    def update_row(self, result_row):
        """Repaint a single existing row (e.g. after it turns vulnerable)."""
        if result_row.model_index is not None:
            idx = result_row.model_index
            if 0 <= idx < len(self._rows):
                self.fireTableRowsUpdated(idx, idx)

    def get_row(self, idx):
        return self._rows[idx]

    def clear(self):
        self._rows = []
        self.fireTableDataChanged()

    def all_rows(self):
        return list(self._rows)


# ===========================================================================
#  VulnRenderer : paints vulnerable rows red across every column
# ===========================================================================
class VulnRenderer(DefaultTableCellRenderer):

    def __init__(self, model):
        self._model = model

    def getTableCellRendererComponent(self, table, value, is_selected,
                                      has_focus, row, column):
        comp = DefaultTableCellRenderer.getTableCellRendererComponent(
            self, table, value, is_selected, has_focus, row, column)
        try:
            model_row = table.convertRowIndexToModel(row)
            r = self._model.get_row(model_row)
            if r is not None and r.color_val is not None:
                # colour reflects the highest-severity probe that reflected
                comp.setBackground(r.color_val)
                comp.setForeground(Color.WHITE)
            elif not is_selected:
                comp.setBackground(table.getBackground())
                comp.setForeground(table.getForeground())
        except Exception:
            pass
        return comp


# ===========================================================================
#  ExtensionUI : the "XSS Test" suite tab (settings + table + log)
# ===========================================================================
class ExtensionUI(ITab):

    def __init__(self, callbacks, config, logger):
        self._callbacks = callbacks
        self._cfg = config
        self._logger = logger
        self.model = ResultsTableModel()
        self._repeater_counter = 0     # for XSS-1, XSS-2, ... Repeater tabs
        self._count_monitored = 0
        self._count_reflected = 0
        self._build()

    # ---- ITab ----------------------------------------------------------
    def getTabCaption(self):
        return "XSS Test"

    def getUiComponent(self):
        return self._root

    # ---- UI construction ----------------------------------------------
    def _build(self):
        self._root = JPanel(BorderLayout())

        # settings panel (top)
        settings = self._build_settings()

        # results table (center)
        self.table = JTable(self.model)
        self.table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION)
        self.table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF)
        self.table.getColumnModel().getColumn(2).setPreferredWidth(420)  # URL
        # red-row renderer for vulnerable findings (applied to every column)
        renderer = VulnRenderer(self.model)
        for i in range(self.model.getColumnCount()):
            self.table.getColumnModel().getColumn(i).setCellRenderer(renderer)

        # sortable columns (Status + Length sort numerically)
        self.sorter = TableRowSorter(self.model)
        self.sorter.setComparator(4, self._IntComparator())   # Status
        self.sorter.setComparator(6, self._IntComparator())   # Length
        self.table.setRowSorter(self.sorter)

        table_scroll = JScrollPane(self.table)

        # right-click menu + double-click handler
        self.table.addMouseListener(self._TableMouse(self))

        # log pane (bottom)
        self.log_area = JTextArea()
        self.log_area.setEditable(False)
        self.log_area.setFont(Font("Monospaced", Font.PLAIN, 12))
        log_scroll = JScrollPane(self.log_area)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, log_scroll)
        split.setResizeWeight(0.72)

        self._root.add(settings, BorderLayout.NORTH)
        self._root.add(split, BorderLayout.CENTER)
        self._root.add(self._build_statusbar(), BorderLayout.SOUTH)

    class _IntComparator(Comparator):
        """Numeric comparator so Status/Length columns sort as numbers."""
        def compare(self, a, b):
            try:
                return cmp(int(a), int(b))
            except Exception:
                return 0

    def _build_statusbar(self):
        bar = JPanel(BorderLayout())
        self.stats_label = JLabel(" Monitored: 0    Reflected: 0 ")
        legend = JLabel("Legend:  '  = blue    \"  = green    <> = red    "
                        "custom = orange        ")
        author = JLabel("xss_test  -  created by huzaifa0x0   ")
        author.setFont(Font("SansSerif", Font.BOLD, 12))
        left = JPanel(FlowLayout(FlowLayout.LEFT))
        left.add(self.stats_label)
        left.add(legend)
        bar.add(left, BorderLayout.WEST)
        bar.add(author, BorderLayout.EAST)
        bar.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6))
        return bar

    def _refresh_stats(self):
        self.stats_label.setText(" Monitored: %d    Reflected: %d " %
                                 (self._count_monitored, self._count_reflected))

    def _build_settings(self):
        panel = JPanel(BorderLayout())
        panel.setBorder(BorderFactory.createTitledBorder(
            "xss_test settings  (created by huzaifa0x0)"))

        checks = JPanel(GridLayout(0, 4, 6, 4))
        self.cb_enabled = self._checkbox("Enable Extension", self._cfg.enabled)
        self.cb_get = self._checkbox("Enable GET", self._cfg.enable_get)
        self.cb_post = self._checkbox("Enable POST", self._cfg.enable_post)
        self.cb_json = self._checkbox("Enable JSON", self._cfg.enable_json)
        self.cb_multipart = self._checkbox("Enable Multipart", self._cfg.enable_multipart)
        self.cb_xml = self._checkbox("Enable XML", self._cfg.enable_xml)
        self.cb_logging = self._checkbox("Enable Logging", self._cfg.enable_logging)
        self.cb_highlight = self._checkbox("Highlight Findings", self._cfg.highlight)
        self.cb_swap = self._checkbox("Method Swap GET<->POST",
                                      self._cfg.enable_method_swap)
        self.cb_path = self._checkbox("Path Injection", self._cfg.enable_path_injection)
        self.cb_stored = self._checkbox("Stored/Re-visit Scan",
                                        self._cfg.enable_stored)
        # --- reflection-probe selection ---
        self.cb_squote = self._checkbox("Check '  (single quote)",
                                        self._cfg.check_squote)
        self.cb_dquote = self._checkbox("Check \"  (double quote)",
                                        self._cfg.check_dquote)
        self.cb_angle = self._checkbox("Check <> (angle brackets)",
                                       self._cfg.check_angle)
        # "Reflected only" is a view filter, not a config flag
        self.cb_refl_only = JCheckBox("Show Reflected Only", False)
        self.cb_refl_only.addActionListener(self._VulnFilterToggle(self))
        for cb in (self.cb_enabled, self.cb_get, self.cb_post, self.cb_json,
                   self.cb_multipart, self.cb_xml, self.cb_logging,
                   self.cb_highlight, self.cb_swap, self.cb_path, self.cb_stored,
                   self.cb_squote, self.cb_dquote, self.cb_angle,
                   self.cb_refl_only):
            checks.add(cb)

        fields = JPanel(GridLayout(0, 2, 6, 4))
        fields.add(JLabel("Custom Payload (empty = skip):"))
        self.tf_custom = JTextField(self._cfg.custom_payload)
        fields.add(self.tf_custom)
        fields.add(JLabel("Maximum Threads (applied on reload):"))
        self.tf_threads = JTextField(str(self._cfg.max_threads))
        fields.add(self.tf_threads)
        fields.add(JLabel("Ignore Extensions (comma separated):"))
        self.tf_ignore = JTextField(",".join(self._cfg.ignore_extensions))
        fields.add(self.tf_ignore)

        buttons = JPanel(FlowLayout(FlowLayout.LEFT))
        apply_btn = JButton("Apply Settings", actionPerformed=self._apply)
        clear_btn = JButton("Clear Results", actionPerformed=self._clear)
        export_btn = JButton("Export CSV", actionPerformed=self._export_csv)
        buttons.add(apply_btn)
        buttons.add(clear_btn)
        buttons.add(export_btn)

        inner = JPanel(BorderLayout())
        inner.add(checks, BorderLayout.NORTH)
        inner.add(fields, BorderLayout.CENTER)
        inner.add(buttons, BorderLayout.SOUTH)
        panel.add(inner, BorderLayout.CENTER)
        return panel

    def _checkbox(self, label, state):
        cb = JCheckBox(label, state)
        cb.addActionListener(self._LiveToggle(self))
        return cb

    # ---- settings syncing ---------------------------------------------
    def _apply(self, event=None):
        self._sync_config()
        probes = ", ".join(p["label"] for p in build_probes(self._cfg)) or "none"
        self._logger.info("Settings applied. Active probes: %s" % probes)

    def _sync_config(self):
        self._cfg.enabled = self.cb_enabled.isSelected()
        self._cfg.enable_get = self.cb_get.isSelected()
        self._cfg.enable_post = self.cb_post.isSelected()
        self._cfg.enable_json = self.cb_json.isSelected()
        self._cfg.enable_multipart = self.cb_multipart.isSelected()
        self._cfg.enable_xml = self.cb_xml.isSelected()
        self._cfg.enable_logging = self.cb_logging.isSelected()
        self._cfg.highlight = self.cb_highlight.isSelected()
        self._cfg.enable_method_swap = self.cb_swap.isSelected()
        self._cfg.enable_path_injection = self.cb_path.isSelected()
        self._cfg.enable_stored = self.cb_stored.isSelected()
        self._cfg.check_squote = self.cb_squote.isSelected()
        self._cfg.check_dquote = self.cb_dquote.isSelected()
        self._cfg.check_angle = self.cb_angle.isSelected()
        # custom payload may legitimately be empty (disables the custom check)
        self._cfg.custom_payload = self.tf_custom.getText()
        try:
            self._cfg.max_threads = max(1, int(self.tf_threads.getText().strip()))
        except Exception:
            pass

        raw = self.tf_ignore.getText()
        exts = [e.strip().lower() for e in raw.split(",") if e.strip()]
        if exts:
            self._cfg.ignore_extensions = exts

    class _LiveToggle(ActionListener):
        """Update config immediately whenever a checkbox is toggled."""
        def __init__(self, ui):
            self.ui = ui
        def actionPerformed(self, event):
            self.ui._sync_config()

    class _VulnFilterToggle(ActionListener):
        """Show only rows that have at least one reflection when checked."""
        def __init__(self, ui):
            self.ui = ui
        def actionPerformed(self, event):
            self.ui._apply_reflected_filter(event.getSource().isSelected())

    def _apply_reflected_filter(self, only_reflected):
        if not only_reflected:
            self.sorter.setRowFilter(None)
            return
        model = self.model

        class _Filter(RowFilter):
            def include(self, entry):
                try:
                    return model.get_row(entry.getIdentifier()).has_reflection()
                except Exception:
                    return True
        self.sorter.setRowFilter(_Filter())

    # ---- table actions -------------------------------------------------
    def _clear(self, event=None):
        self.model.clear()
        self._count_monitored = 0
        self._count_reflected = 0
        self._refresh_stats()

    def _export_csv(self, event=None):
        chooser = JFileChooser()
        chooser.setSelectedFile(File("xss_results.csv"))
        if chooser.showSaveDialog(self._root) != JFileChooser.APPROVE_OPTION:
            return
        path = chooser.getSelectedFile().getAbsolutePath()
        try:
            f = open(path, "w")
            try:
                f.write(",".join(ResultsTableModel.COLUMNS) + "\n")
                for r in self.model.all_rows():
                    cells = [r.time, r.method, r.url, r.param, str(r.status),
                             r.reflection, str(r.length)]
                    # CSV-escape each cell
                    esc = ['"%s"' % c.replace('"', '""') for c in cells]
                    f.write(",".join(esc) + "\n")
            finally:
                f.close()
            self._logger.info("Exported %d rows to %s" %
                              (self.model.getRowCount(), path))
        except Exception:
            self._logger.error("export_csv", sys.exc_info())

    def _selected_rows(self):
        # convert view indices -> model indices (table may be sorted/filtered)
        rows = []
        for view_idx in self.table.getSelectedRows():
            rows.append(self.model.get_row(
                self.table.convertRowIndexToModel(view_idx)))
        return rows

    def _send_to_repeater(self, rows):
        for r in rows:
            self._repeater_counter += 1
            tab_name = "XSS-%d" % self._repeater_counter
            self._callbacks.sendToRepeater(r.host, r.port, r.https,
                                           r.request, tab_name)

    def _send_to_intruder(self, rows):
        for r in rows:
            self._callbacks.sendToIntruder(r.host, r.port, r.https, r.request)

    def _copy_url(self, rows):
        Utilities(None).copy_to_clipboard(
            "\n".join([r.url for r in rows]))

    def _copy_request(self, rows):
        helpers_txt = "\n\n".join(
            [self._callbacks.getHelpers().bytesToString(r.request) for r in rows])
        Utilities(None).copy_to_clipboard(helpers_txt)

    # ---- mouse (double-click + context menu) --------------------------
    class _TableMouse(MouseAdapter):
        def __init__(self, ui):
            self.ui = ui

        def mousePressed(self, event):
            self._maybe_popup(event)

        def mouseReleased(self, event):
            self._maybe_popup(event)

        def mouseClicked(self, event):
            # double-click -> send to Repeater
            if event.getClickCount() == 2:
                rows = self.ui._selected_rows()
                if rows:
                    self.ui._send_to_repeater(rows)

        def _maybe_popup(self, event):
            if not event.isPopupTrigger():
                return
            table = self.ui.table
            row = table.rowAtPoint(event.getPoint())
            if row >= 0 and not table.isRowSelected(row):
                table.setRowSelectionInterval(row, row)
            self._popup().show(event.getComponent(), event.getX(), event.getY())

        def _popup(self):
            ui = self.ui
            menu = JPopupMenu()

            def item(label, handler):
                mi = JMenuItem(label)
                mi.addActionListener(self._Handler(ui, handler))
                return mi

            menu.add(item("Send to Repeater",
                          lambda rows: ui._send_to_repeater(rows)))
            menu.add(item("Send to Intruder",
                          lambda rows: ui._send_to_intruder(rows)))
            menu.add(item("Copy URL", lambda rows: ui._copy_url(rows)))
            menu.add(item("Copy Request", lambda rows: ui._copy_request(rows)))
            menu.addSeparator()
            menu.add(item("Clear Results", lambda rows: ui._clear()))
            menu.add(item("Export CSV", lambda rows: ui._export_csv()))
            return menu

        class _Handler(ActionListener):
            def __init__(self, ui, fn):
                self.ui = ui
                self.fn = fn
            def actionPerformed(self, event):
                self.fn(self.ui._selected_rows())

    # ---- thread-safe UI updates ---------------------------------------
    def add_row_live(self, result_row):
        """Add a monitored request row the instant it is seen (live)."""
        def _do():
            self.model.add_row(result_row)
            self._count_monitored += 1
            if result_row.has_reflection():
                self._count_reflected += 1
            self._refresh_stats()
        SwingUtilities.invokeLater(_do)

    def update_row(self, result_row, became_reflected=False):
        """Repaint an existing row after a new reflection is confirmed."""
        def _do():
            self.model.update_row(result_row)
            if became_reflected:
                self._count_reflected += 1
                self._refresh_stats()
        SwingUtilities.invokeLater(_do)

    def append_log(self, text):
        def _do():
            self.log_area.append(text + "\n")
            self.log_area.setCaretPosition(self.log_area.getDocument().getLength())
        SwingUtilities.invokeLater(_do)


# ===========================================================================
#  Scanner : worker pool, queue, rate limiting, dedup cache
# ===========================================================================
class Scanner(object):

    def __init__(self, callbacks, helpers, config, utils, parser, builder,
                 detector, logger, ui):
        self._callbacks = callbacks
        self._helpers = helpers
        self._cfg = config
        self._utils = utils
        self._parser = parser
        self._builder = builder
        self._detector = detector
        self._logger = logger
        self._ui = ui

        self._queue = Queue.Queue()
        self._workers = []
        self._running = True

        # dedup cache: set of "METHOD|PATH|KIND|PARAM" already scheduled
        self._tested = set()
        self._tested_lock = threading.Lock()

        # live-monitor row registry: id -> ResultRow (so workers can update)
        self._id_lock = threading.Lock()
        self._next_id = 0
        self._rows_by_id = {}
        # params proven to reflect this session, mapping key -> probe dict
        # (pre-flags/colours future live rows for the same endpoint)
        self._reflected_keys = {}

        # stored / "re-visit" detection: every probe value we have actually
        # injected (value -> probe dict), plus a de-dup set so each stored hit
        # is logged once per (probe, path).
        self._sent_probe_values = {}
        self._sent_lock = threading.Lock()
        self._stored_seen = set()

        # rate limiter state
        self._rl_lock = threading.Lock()
        self._last_request = 0.0

    # ---- lifecycle -----------------------------------------------------
    def start(self):
        for i in range(self._cfg.max_threads):
            t = threading.Thread(target=self._worker_loop,
                                 name="xss_test-worker-%d" % i)
            t.setDaemon(True)
            t.start()
            self._workers.append(t)
        self._logger.info("Started %d worker thread(s)." % len(self._workers))

    def stop(self):
        self._running = False
        # unblock any waiting workers with sentinels
        for _ in self._workers:
            self._queue.put(None)

    # ---- called from the HTTP listener --------------------------------
    def schedule(self, message_info):
        """
        LIVE MONITOR: add a row for every in-scope request as soon as it is
        seen, then queue one active test per not-yet-tested parameter. Rows
        turn red when a reflection is confirmed.
        """
        request = message_info.getRequest()
        response = message_info.getResponse()
        if request is None:
            return

        req_info = self._helpers.analyzeRequest(message_info)
        method = req_info.getMethod()
        url = req_info.getUrl()

        # scope + static gates apply to the live monitor too
        if not self._callbacks.isInScope(url):
            return
        if self._utils.has_ignored_extension(url, self._cfg.ignore_extensions):
            return

        # original response metadata for the monitored row
        status, length = 0, 0
        if response is not None:
            r_info = self._helpers.analyzeResponse(response)
            status = r_info.getStatusCode()
            length = len(response) - r_info.getBodyOffset()

        service = message_info.getHttpService()
        row = ResultRow(
            self._utils.now(), method, url.toString(), "", status, "NO",
            length, request, response,
            service.getHost(), service.getPort(),
            service.getProtocol() == "https")

        # STORED / re-visit detection: every page load is scanned for a probe
        # we planted earlier (e.g. an updated profile that only echoes the
        # payload back inside value="..." on a later visit).
        self._stored_scan(row, response, method, url, message_info)

        # is this request eligible for ACTIVE testing?
        testable = (response is not None
                    and method in ("GET", "POST")
                    and self._is_testable_response(response))
        if method == "GET" and not self._cfg.enable_get:
            testable = False
        if method == "POST" and not self._cfg.enable_post:
            testable = False

        path = url.getPath()
        probes = build_probes(self._cfg)     # only the SELECTED probes
        jobs = []
        if testable and probes:
            # --- parameter placements (native + optional method swap) ------
            for desc in self._parser.parse(request, req_info, method):
                variants = ["native"]
                if (desc["kind"] in ("url", "body")
                        and self._cfg.enable_method_swap):
                    variants.append("swap")
                for variant in variants:
                    place_label = self._param_label(desc, variant)
                    for probe in probes:
                        key = "%s|%s|param|%s|%s|%s" % (
                            method, path, desc["name"], variant, probe["id"])
                        self._preflag(row, key, place_label)
                        if self._already_tested(key):
                            continue
                        jobs.append({"placement": "param", "desc": desc,
                                     "variant": variant, "probe": probe,
                                     "label": place_label})

            # --- path placement (inject probe into the URL path) -----------
            if self._cfg.enable_path_injection:
                for probe in probes:
                    key = "%s|%s|path|%s" % (method, path, probe["id"])
                    self._preflag(row, key, "PATH")
                    if self._already_tested(key):
                        continue
                    jobs.append({"placement": "path", "desc": None,
                                 "variant": None, "probe": probe,
                                 "label": "PATH"})

        # register + show the monitored row (live), assigning a stable id
        with self._id_lock:
            rid = self._next_id
            self._next_id += 1
        row.rid = rid
        self._rows_by_id[rid] = row
        self._ui.add_row_live(row)

        # queue the active tests
        for spec in jobs:
            spec.update({
                "request": request,
                "method": method,
                "path": path,
                "url": url.toString(),
                "row_id": rid,
                "message_info": message_info,
                "service": service,
            })
            self._queue.put(spec)

    def _preflag(self, row, key, place_label):
        """If this key already reflected earlier, colour the new live row now."""
        probe = self._reflected_keys.get(key)
        if probe is not None:
            row.add_reflection(probe)
            self._add_param(row, place_label)

    def _stored_scan(self, row, response, method, url, message_info):
        """
        Scan a normally-loaded page for any probe value we planted earlier.
        Because each probe carries a random per-session canary, a match here
        means the payload was STORED and echoed back on this page (classic
        edit-function / re-visit XSS). The current row is coloured accordingly
        and each (probe, path) hit is logged once.
        """
        if not self._cfg.enable_stored or response is None:
            return
        with self._sent_lock:
            sent = dict(self._sent_probe_values)   # value -> probe snapshot
        if not sent:
            return

        body = self._detector.body_str(response)
        if not body:
            return
        path = url.getPath()

        for value, probe in sent.items():
            if value in body:
                row.add_reflection(probe)
                self._add_param(row, "STORED")
                skey = probe["id"] + "|" + path
                with self._tested_lock:
                    is_new = skey not in self._stored_seen
                    self._stored_seen.add(skey)
                if is_new:
                    self._logger.log_finding(
                        self._utils.now(), method, url.toString(),
                        "STORED (re-visit)", probe["label"], row.status,
                        row.length, True)
                    # the browsed proxy item IS writable -> highlight it
                    if self._cfg.highlight:
                        try:
                            message_info.setHighlight(probe["hl"])
                            message_info.setComment(
                                "STORED XSS reflection (%s) echoed on page load"
                                % probe["label"])
                        except Exception:
                            pass

    def _param_label(self, desc, variant):
        """Human label for a parameter, annotated with the swap technique."""
        if variant != "swap":
            return desc["name"]
        arrow = "GET->POST" if desc["kind"] == "url" else "POST->GET"
        return "%s [%s]" % (desc["name"], arrow)

    def _add_param(self, row, name):
        """Append a parameter name to a row's Parameter cell without dupes."""
        existing = [p.strip() for p in row.param.split(",") if p.strip()]
        if name not in existing:
            existing.append(name)
        row.param = ", ".join(existing)

    def _is_testable_response(self, response):
        info = self._helpers.analyzeResponse(response)
        mime = info.getStatedMimeType() or info.getInferredMimeType() or ""
        return mime in self._cfg.testable_mimes

    def _already_tested(self, key):
        """Return True if already scheduled; otherwise record and return False."""
        with self._tested_lock:
            if key in self._tested:
                return True
            self._tested.add(key)
            return False

    # ---- worker loop ---------------------------------------------------
    def _worker_loop(self):
        while self._running:
            job = self._queue.get()
            try:
                if job is None:            # sentinel -> shutdown
                    break
                self._process(job)
            except Exception:
                self._logger.error("worker", sys.exc_info())
            finally:
                self._queue.task_done()

    def _rate_limit(self):
        """Ensure at least rate_limit_ms between outgoing requests (global)."""
        gap = self._cfg.rate_limit_ms / 1000.0
        with self._rl_lock:
            wait = self._last_request + gap - time.time()
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.time()

    def _process(self, job):
        probe = job["probe"]
        placement = job["placement"]
        value = probe["value"]
        marker = probe["value"]           # decoded string we search for
        label = job["label"]

        # build the test request for this placement + probe value
        if placement == "path":
            injected = self._builder.build_path(job["request"], value)
            method_used = job["method"]
        elif job["variant"] == "swap":
            injected, method_used = self._builder.build_method_swap(
                job["request"], job["desc"], value)
        else:
            injected = self._builder.build(job["request"], job["desc"], value)
            method_used = job["method"]
        if injected is None:
            return

        # remember this probe value has been planted -> stored-scan can find it
        # if it later surfaces on a normal page load.
        if self._cfg.enable_stored:
            with self._sent_lock:
                self._sent_probe_values[value] = probe

        self._rate_limit()

        service = job["service"]
        try:
            rr = self._callbacks.makeHttpRequest(service, injected)
        except Exception:
            self._logger.error("makeHttpRequest", sys.exc_info())
            return

        response = rr.getResponse() if rr is not None else None
        analysis = self._detector.analyze(response, marker)

        ts = self._utils.now()
        reflected = analysis["reflected"]

        # log every test (probe = which char/payload was checked)
        self._logger.log_finding(ts, method_used, job["url"], label,
                                 probe["label"], analysis["status"],
                                 analysis["length"], reflected)

        if not reflected:
            return

        # remember this (placement, probe) reflected -> pre-flag future rows
        with self._tested_lock:
            if placement == "path":
                rkey = "%s|%s|path|%s" % (job["method"], job["path"], probe["id"])
            else:
                rkey = "%s|%s|param|%s|%s|%s" % (
                    job["method"], job["path"], job["desc"]["name"],
                    job["variant"], probe["id"])
            self._reflected_keys[rkey] = probe

        # update the monitored row: record the probe, recolour, attach PoC
        row = self._rows_by_id.get(job["row_id"])
        if row is not None:
            became = not row.has_reflection()   # first reflection on this row?
            row.add_reflection(probe)
            self._add_param(row, label)
            # keep the most-severe probe's request as the row PoC
            if row.color_val is probe["color"] or row.request is None:
                row.request = injected
                row.response = response
                row.status = analysis["status"]
                row.length = analysis["length"]
            self._ui.update_row(row, became_reflected=became)

        # colour the ORIGINAL proxy history item by probe severity
        if self._cfg.highlight:
            try:
                mi = job["message_info"]
                mi.setHighlight(probe["hl"])
                mi.setComment("Reflected XSS probe (%s) | Where: %s | "
                              "Payload: %s" % (probe["label"], label, value))
            except Exception:
                pass


# ===========================================================================
#  BurpExtender : entry point wiring everything together
# ===========================================================================
class BurpExtender(IBurpExtender, IHttpListener, IExtensionStateListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("xss_test")

        stdout = PrintWriter(callbacks.getStdout(), True)

        # --- build components ------------------------------------------
        self._cfg = Config()
        self._utils = Utilities(self._helpers)
        self._logger = Logger(stdout, self._cfg)
        self._parser = ParameterParser(self._helpers, self._utils, self._cfg)
        self._builder = RequestBuilder(self._helpers, self._utils, self._cfg)
        self._detector = ReflectionDetector(self._helpers, self._cfg)

        self._ui = ExtensionUI(callbacks, self._cfg, self._logger)
        self._logger.attach_ui(self._ui)

        self._scanner = Scanner(callbacks, self._helpers, self._cfg,
                                self._utils, self._parser, self._builder,
                                self._detector, self._logger, self._ui)

        # --- register with Burp ----------------------------------------
        callbacks.addSuiteTab(self._ui)
        callbacks.registerHttpListener(self)
        callbacks.registerExtensionStateListener(self)

        self._scanner.start()
        self._logger.info("xss_test loaded (created by huzaifa0x0). "
                          "Monitoring in-scope Proxy traffic.")

    # ---- IHttpListener -------------------------------------------------
    def processHttpMessage(self, tool_flag, message_is_request, message_info):
        try:
            # react on RESPONSES only, from the Proxy tool (HTTP history)
            if message_is_request:
                return
            if tool_flag != self._callbacks.TOOL_PROXY:
                return
            if not self._cfg.enabled:
                return
            self._scanner.schedule(message_info)
        except Exception:
            self._logger.error("processHttpMessage", sys.exc_info())

    # ---- IExtensionStateListener --------------------------------------
    def extensionUnloaded(self):
        try:
            self._scanner.stop()
            self._logger.info("xss_test unloaded. Workers stopped.")
        except Exception:
            pass

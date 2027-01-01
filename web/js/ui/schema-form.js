/**
 * Declarative JSON-schema form & modal renderer (docs/03).
 *
 * Supported field types:
 * - text, password, textarea, number, select, checkbox, cidr
 * - node-picker, storage-picker, bridge-picker, iso-picker, pci-picker
 * - propstring-group (lossless Proxmox property-string editing via pve-propstring.js)
 * - Basic / Advanced toggle for fields marked `advanced: true`
 */

import { apiGetSwr } from "../lib/api.js";
import { badge, clear, el, formatBytes } from "../lib/dom.js";
import { PropString } from "../lib/pve-propstring.js";
import { getNodes } from "../lib/store.js";
import { openModal } from "./modal.js";

const IPV4_CIDR_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\/(?:3[0-2]|[12]?\d)$/;
const IPV6_CIDR_RE = /^[0-9a-fA-F:]+\/(?:12[0-8]|1[01]\d|[1-9]?\d)$/;

export function isValidCidr(value, allowDhcp = true) {
  const s = String(value || "").trim();
  if (!s) {
    return true;
  }
  if (allowDhcp && (s.toLowerCase() === "dhcp" || s.toLowerCase() === "manual")) {
    return true;
  }
  return IPV4_CIDR_RE.test(s) || IPV6_CIDR_RE.test(s);
}

function getEffectiveNode(values, context) {
  return values.node || context?.node || getNodes()[0]?.node || "pve-01";
}

function populateSelectOptions(selectEl, options, currentVal, placeholder) {
  clear(selectEl);
  if (placeholder) {
    selectEl.appendChild(el("option", { value: "", text: placeholder }));
  }
  let matched = false;
  for (const opt of options) {
    const val = typeof opt === "object" ? String(opt.value ?? "") : String(opt);
    const label = typeof opt === "object" ? String(opt.label ?? val) : String(opt);
    const optEl = el("option", { value: val, text: label });
    if (String(currentVal ?? "") === val) {
      optEl.selected = true;
      matched = true;
    }
    selectEl.appendChild(optEl);
  }
  if (!matched && currentVal !== undefined && currentVal !== null && String(currentVal) !== "") {
    const custom = el("option", {
      value: String(currentVal),
      text: `${currentVal} (current)`,
      selected: true,
    });
    selectEl.appendChild(custom);
  }
}

export function createSchemaForm({
  schema = [],
  initialValues = {},
  context = {},
  onChange = null,
} = {}) {
  const values = {};
  for (const field of schema) {
    if (initialValues && initialValues[field.name] !== undefined) {
      values[field.name] = initialValues[field.name];
    } else if (field.default !== undefined) {
      values[field.name] = field.default;
    }
  }

  let showAdvanced = false;
  const hasAdvanced = schema.some((f) => Boolean(f.advanced));
  const fieldRefs = new Map();
  const asyncReloaders = [];

  const root = el("div", { className: "sf-root" });
  const header = el("div", { className: "sf-header" });
  const grid = el("div", { className: "sf-grid" });

  if (hasAdvanced) {
    const advCheckbox = el("input", {
      type: "checkbox",
      checked: showAdvanced,
      onChange: (ev) => {
        showAdvanced = ev.target.checked;
        syncVisibility();
      },
    });
    header.append(
      el("span", { className: "muted", text: "Form fields" }),
      el(
        "label",
        { className: "sf-checkbox-row", style: { paddingTop: "0", cursor: "pointer" } },
        advCheckbox,
        el("span", { text: "Advanced" })
      )
    );
    root.appendChild(header);
  }

  root.appendChild(grid);

  function notifyChange(fieldName) {
    syncVisibility();
    if (fieldName === "node") {
      for (const reload of asyncReloaders) {
        reload();
      }
    }
    if (typeof onChange === "function") {
      onChange({ ...values }, fieldName);
    }
  }

  function setError(name, msg) {
    const ref = fieldRefs.get(name);
    if (!ref) {
      return;
    }
    ref.errorEl.textContent = msg || "";
    ref.errorEl.hidden = !msg;
  }

  function renderFieldControl(field) {
    const type = field.type || "text";
    const curVal = values[field.name];

    if (type === "checkbox") {
      const truthy = curVal === true || curVal === 1 || curVal === "1" || curVal === "on";
      const cb = el("input", {
        type: "checkbox",
        checked: truthy,
        onChange: (ev) => {
          values[field.name] = field.pveBool ? (ev.target.checked ? 1 : 0) : ev.target.checked;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
      return el(
        "label",
        { className: "sf-checkbox-row" },
        cb,
        el("span", { text: field.checkboxLabel || field.label || field.name })
      );
    }

    if (type === "textarea") {
      return el("textarea", {
        rows: field.rows || 3,
        placeholder: field.placeholder || "",
        value: curVal ?? "",
        onInput: (ev) => {
          values[field.name] = ev.target.value;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
    }

    if (type === "number") {
      return el("input", {
        type: "number",
        min: field.min,
        max: field.max,
        step: field.step ?? "any",
        placeholder: field.placeholder || "",
        value: curVal ?? "",
        onInput: (ev) => {
          const raw = ev.target.value;
          values[field.name] = raw === "" ? "" : Number(raw);
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
    }

    if (type === "select") {
      const sel = el("select", {
        onChange: (ev) => {
          values[field.name] = ev.target.value;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
      populateSelectOptions(sel, field.options || [], curVal, field.placeholder);
      return sel;
    }

    if (type === "node-picker") {
      const sel = el("select", {
        onChange: (ev) => {
          values[field.name] = ev.target.value;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
      const loadNodes = async () => {
        let nodes = getNodes();
        if (nodes.length === 0) {
          const snap = await apiGetSwr("/api/cluster/snapshot", { freshMs: 5000 }).catch(() => null);
          nodes = (snap?.resources || []).filter((r) => r.type === "node");
        }
        const opts = nodes.map((n) => ({
          value: n.node,
          label: `${n.node} (${n.status || "online"}, ${formatBytes(n.maxmem || 0)} RAM)`,
        }));
        populateSelectOptions(sel, opts, values[field.name], field.placeholder || "Select node...");
        if (!values[field.name] && opts.length > 0 && !field.placeholder) {
          values[field.name] = opts[0].value;
        }
      };
      loadNodes();
      return sel;
    }

    if (type === "storage-picker") {
      const sel = el("select", {
        onChange: (ev) => {
          values[field.name] = ev.target.value;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
      const loadStorages = async () => {
        const node = getEffectiveNode(values, context);
        const query = field.content ? `?content=${encodeURIComponent(field.content)}` : "";
        const resp = await apiGetSwr(`/api/nodes/${encodeURIComponent(node)}/storage${query}`, {
          freshMs: 5000,
        }).catch(() => null);
        const list = resp?.data || [];
        const opts = list.map((s) => ({
          value: s.storage,
          label: `${s.storage} (${s.type}, ${formatBytes(s.avail ?? Math.max(0, (s.total || 0) - (s.used || 0)))} free)`,
        }));
        populateSelectOptions(sel, opts, values[field.name], field.placeholder || "Select storage...");
      };
      asyncReloaders.push(loadStorages);
      loadStorages();
      return sel;
    }

    if (type === "bridge-picker") {
      const sel = el("select", {
        onChange: (ev) => {
          values[field.name] = ev.target.value;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
      const loadBridges = async () => {
        const node = getEffectiveNode(values, context);
        const [netResp, sdnResp] = await Promise.all([
          apiGetSwr(`/api/nodes/${encodeURIComponent(node)}/network`, { freshMs: 5000 }).catch(() => null),
          apiGetSwr("/api/cluster/sdn", { freshMs: 5000 }).catch(() => null),
        ]);
        const list = (netResp?.data || []).filter((b) => String(b.type || "").includes("bridge"));
        const opts = list.map((b) => ({
          value: b.iface,
          label: `${b.iface}${b.cidr ? ` — ${b.cidr}` : ""}${b.comments ? ` (${b.comments})` : ""}`,
        }));
        const vnets = (sdnResp?.data?.vnets || []).filter((v) => v?.vnet && v.state !== "deleted");
        for (const v of vnets) {
          opts.push({
            value: v.vnet,
            label: `${v.vnet} (SDN VNet · ${v.zone}${v.tag ? ` · tag ${v.tag}` : ""})`,
          });
        }
        populateSelectOptions(sel, opts, values[field.name], field.placeholder || "Select bridge...");
      };
      asyncReloaders.push(loadBridges);
      loadBridges();
      return sel;
    }

    if (type === "iso-picker") {
      const sel = el("select", {
        onChange: (ev) => {
          values[field.name] = ev.target.value;
          setError(field.name, "");
          notifyChange(field.name);
        },
      });
      const loadIsos = async () => {
        const node = getEffectiveNode(values, context);
        const contentKind = field.content || "iso";
        const stResp = await apiGetSwr(
          `/api/nodes/${encodeURIComponent(node)}/storage?content=${encodeURIComponent(contentKind)}`,
          { freshMs: 5000 }
        ).catch(() => null);
        const storages = stResp?.data || [];
        const perStorage = await Promise.all(
          storages.map((st) =>
            apiGetSwr(
              `/api/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(st.storage)}/content?content=${encodeURIComponent(contentKind)}`,
              { freshMs: 5000 }
            ).catch(() => null)
          )
        );
        const allItems = [];
        for (const itemResp of perStorage) {
          const items = itemResp?.data || [];
          for (const it of items) {
            allItems.push({
              value: it.volid,
              label: `${it.volid} (${formatBytes(it.size || 0)})`,
            });
          }
        }
        populateSelectOptions(sel, allItems, values[field.name], field.placeholder || "None / Do not use media");
      };
      asyncReloaders.push(loadIsos);
      loadIsos();
      return sel;
    }

    if (type === "pci-picker") {
      const box = el("div", { className: "form-stack", style: { gap: "6px" } });
      const sel = el("select");
      const warnEl = el("div", { className: "sf-pci-warn", hidden: true });
      let pciDevices = [];

      const updatePciWarning = (selectedId) => {
        const dev = pciDevices.find((d) => d.id === selectedId);
        if (!dev) {
          warnEl.hidden = true;
          return;
        }
        const siblings = pciDevices.filter(
          (d) => d.iommugroup === dev.iommugroup && d.id !== dev.id
        );
        if (siblings.length > 0) {
          warnEl.textContent = `Shared IOMMU Group ${dev.iommugroup}: also contains ${siblings.map((s) => `${s.id} (${s.device_name || "PCI device"})`).join(", ")}. Passthrough may require passing the whole group.`;
          warnEl.hidden = false;
        } else {
          warnEl.hidden = true;
        }
      };

      sel.addEventListener("change", (ev) => {
        values[field.name] = ev.target.value;
        setError(field.name, "");
        updatePciWarning(ev.target.value);
        notifyChange(field.name);
      });

      const loadPci = async () => {
        const node = getEffectiveNode(values, context);
        const resp = await apiGetSwr(`/api/nodes/${encodeURIComponent(node)}/hardware/pci`, {
          freshMs: 10000,
        }).catch(() => null);
        pciDevices = resp?.data || [];
        const groupCounts = new Map();
        for (const d of pciDevices) {
          groupCounts.set(d.iommugroup, (groupCounts.get(d.iommugroup) || 0) + 1);
        }
        const opts = pciDevices.map((d) => {
          const shared = (groupCounts.get(d.iommugroup) || 0) > 1 ? " [SHARED]" : "";
          return {
            value: d.id,
            label: `${d.id} · IOMMU ${d.iommugroup}${shared} · ${d.vendor_name || ""} ${d.device_name || ""}`.trim(),
          };
        });
        populateSelectOptions(sel, opts, values[field.name], field.placeholder || "No PCI device selected");
        updatePciWarning(values[field.name]);
      };
      asyncReloaders.push(loadPci);
      loadPci();

      box.append(sel, warnEl);
      return box;
    }

    if (type === "propstring-group") {
      const ps = PropString.parse(String(curVal || ""));
      const defaultKey = field.defaultKey || null;
      const box = el("div", { className: "sf-propstring-box" });
      const subGrid = el("div", { className: "sf-grid" });
      const preview = el("div", {
        className: "sf-propstring-preview",
        text: ps.toString() || "(empty)",
      });

      const syncPropString = () => {
        const serialized = ps.toString();
        values[field.name] = serialized;
        preview.textContent = serialized || "(empty)";
        setError(field.name, "");
        notifyChange(field.name);
      };

      for (const sub of field.fields || []) {
        const subVal = defaultKey
          ? ps.getWithDefaultKey(sub.key, defaultKey)
          : ps.get(sub.key);
        let control;
        if (sub.type === "checkbox") {
          const isOn = subVal === "1" || subVal === "on" || subVal === "true";
          const cb = el("input", {
            type: "checkbox",
            checked: isOn,
            onChange: (ev) => {
              const onVal = sub.onValue ?? "1";
              const offVal = sub.offValue;
              if (ev.target.checked) {
                ps.set(sub.key, onVal);
              } else if (offVal !== undefined) {
                ps.set(sub.key, offVal);
              } else {
                ps.remove(sub.key);
              }
              syncPropString();
            },
          });
          control = el("label", { className: "sf-checkbox-row" }, cb, el("span", { text: sub.label }));
        } else if (sub.type === "select") {
          control = el("select", {
            onChange: (ev) => {
              const v = ev.target.value;
              if (v === "") {
                if (sub.key === defaultKey && !ps.containsKey(sub.key)) {
                  ps.clearLeading();
                } else {
                  ps.remove(sub.key);
                }
              } else if (defaultKey) {
                ps.setWithDefaultKey(sub.key, v, defaultKey);
              } else {
                ps.set(sub.key, v);
              }
              syncPropString();
            },
          });
          populateSelectOptions(control, sub.options || [], subVal ?? "", sub.placeholder);
        } else {
          control = el("input", {
            type: sub.type === "number" ? "number" : "text",
            placeholder: sub.placeholder || "",
            value: subVal ?? "",
            onInput: (ev) => {
              const v = ev.target.value.trim();
              if (v === "") {
                if (sub.key === defaultKey && !ps.containsKey(sub.key)) {
                  ps.clearLeading();
                } else {
                  ps.remove(sub.key);
                }
              } else if (defaultKey) {
                ps.setWithDefaultKey(sub.key, v, defaultKey);
              } else {
                ps.set(sub.key, v);
              }
              syncPropString();
            },
          });
        }
        subGrid.appendChild(
          el(
            "div",
            { className: `sf-field ${sub.fullWidth ? "full" : ""}` },
            sub.type === "checkbox" ? null : el("label", { className: "sf-label", text: sub.label }),
            control
          )
        );
      }

      box.append(subGrid, el("div", { className: "sf-label", text: "Serialized Property String (unknown keys preserved):" }), preview);
      return box;
    }

    // Default: text / password / cidr
    const inputProps = {
      type: type === "password" ? "password" : "text",
      placeholder: field.placeholder || (type === "cidr" ? "192.168.10.50/24 or dhcp" : ""),
      value: curVal ?? "",
      onInput: (ev) => {
        values[field.name] = ev.target.value;
        setError(field.name, "");
        notifyChange(field.name);
      },
    };
    if (type === "password") {
      inputProps.autocomplete = field.autocomplete || "new-password";
    } else if (field.autocomplete) {
      inputProps.autocomplete = field.autocomplete;
    }
    return el("input", inputProps);
  }

  for (const field of schema) {
    const isFull =
      field.fullWidth ||
      field.type === "propstring-group" ||
      field.type === "textarea" ||
      field.type === "pci-picker";
    const wrapper = el("div", { className: `sf-field ${isFull ? "full" : ""}` });

    if (field.type !== "checkbox") {
      const labelRow = el(
        "div",
        { className: "sf-label-row" },
        el("label", {
          className: "sf-label",
          text: `${field.label || field.name}${field.required ? " *" : ""}`,
        }),
        field.advanced ? badge("Advanced") : null
      );
      wrapper.appendChild(labelRow);
    }

    const control = renderFieldControl(field);
    wrapper.appendChild(control);

    if (field.help) {
      wrapper.appendChild(el("div", { className: "sf-help", text: field.help }));
    }

    const errorEl = el("div", { className: "sf-error", hidden: true });
    wrapper.appendChild(errorEl);

    grid.appendChild(wrapper);
    fieldRefs.set(field.name, { field, wrapper, errorEl });
  }

  function syncVisibility() {
    for (const { field, wrapper } of fieldRefs.values()) {
      let visible = !field.advanced || showAdvanced;
      if (visible && typeof field.visibleWhen === "function") {
        visible = Boolean(field.visibleWhen(values));
      }
      wrapper.hidden = !visible;
    }
  }

  syncVisibility();

  function validate() {
    let valid = true;
    for (const { field, wrapper } of fieldRefs.values()) {
      if (wrapper.hidden) {
        setError(field.name, "");
        continue;
      }
      const val = values[field.name];
      const str = val === null || val === undefined ? "" : String(val).trim();

      if (field.required && str === "") {
        setError(field.name, `${field.label || field.name} is required`);
        valid = false;
        continue;
      }
      if (field.type === "cidr" && str !== "" && !isValidCidr(str, field.allowDhcp !== false)) {
        setError(field.name, "Expected valid IPv4/IPv6 CIDR (e.g. 192.168.10.50/24) or dhcp");
        valid = false;
        continue;
      }
      if (field.type === "number" && str !== "") {
        const num = Number(val);
        if (!Number.isFinite(num)) {
          setError(field.name, "Must be a valid number");
          valid = false;
          continue;
        }
        if (field.min !== undefined && num < field.min) {
          setError(field.name, `Minimum value is ${field.min}`);
          valid = false;
          continue;
        }
        if (field.max !== undefined && num > field.max) {
          setError(field.name, `Maximum value is ${field.max}`);
          valid = false;
          continue;
        }
      }
      if (typeof field.validate === "function") {
        const customErr = field.validate(val, values);
        if (customErr) {
          setError(field.name, customErr);
          valid = false;
          continue;
        }
      }
      setError(field.name, "");
    }
    return valid;
  }

  return {
    element: root,
    validate,
    getValues() {
      return { ...values };
    },
    scrubSecrets() {
      for (const field of schema) {
        if (field.type === "password") {
          values[field.name] = "";
        }
      }
    },
  };
}

export function openSchemaModal({
  title,
  subtitle = "",
  schema,
  initialValues = {},
  context = {},
  submitLabel = "Save",
  width = 680,
  onSubmit,
  onClose = null,
} = {}) {
  let formApi = null;
  let errorBanner = null;
  let modalBodyEl = null;

  const scrubSensitiveInputs = () => {
    if (formApi && typeof formApi.scrubSecrets === "function") {
      formApi.scrubSecrets();
    }
    if (!modalBodyEl) return;
    for (const inp of modalBodyEl.querySelectorAll('input[type="password"]')) {
      inp.value = "";
    }
  };

  return openModal({
    title,
    subtitle,
    width,
    onClose: () => {
      scrubSensitiveInputs();
      if (typeof onClose === "function") {
        onClose();
      }
    },
    renderBody: (bodyEl) => {
      modalBodyEl = bodyEl;
      errorBanner = el("div", { className: "notice error", hidden: true });
      formApi = createSchemaForm({ schema, initialValues, context });
      bodyEl.append(errorBanner, formApi.element);
    },
    actions: [
      {
        label: "Cancel",
        variant: "secondary",
        onClick: (modal) => modal.close(),
      },
      {
        label: submitLabel,
        variant: "primary",
        onClick: async (modal, btn) => {
          if (!formApi.validate()) {
            return;
          }
          errorBanner.hidden = true;
          btn.disabled = true;
          try {
            if (typeof onSubmit === "function") {
              await onSubmit(formApi.getValues(), modal);
            }
            scrubSensitiveInputs();
            modal.close();
          } catch (err) {
            errorBanner.textContent = err?.message || "Operation failed";
            errorBanner.hidden = false;
          } finally {
            btn.disabled = false;
          }
        },
      },
    ],
  });
}

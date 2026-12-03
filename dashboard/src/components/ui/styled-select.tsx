"use client";

import { useEffect, useId, useRef, useState, useSyncExternalStore, type ComponentPropsWithoutRef } from "react";
import { Check, ChevronDown } from "lucide-react";
import { Select } from "radix-ui";
import styles from "./styled-select.module.css";

type Props = ComponentPropsWithoutRef<"select">;
const subscribe = () => () => {};
const nativePicker = () => CSS.supports("appearance: base-select") && CSS.supports("selector(::picker(select))");

export function StyledSelect(props: Props) {
  const native = useSyncExternalStore(subscribe, nativePicker, () => true);
  if (native || props.multiple || props.size) {
    return <span className={styles.native} data-slot="styled-select">
      <select {...props} data-slot="styled-select-trigger" />
    </span>;
  }
  return <ListPicker {...props} />;
}

function ListPicker({ id, className, style, children, onChange, onInvalid, ...props }: Props) {
  const backing = useRef<HTMLSelectElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const generatedId = useId();
  const [options, setOptions] = useState<Array<{value: string; label: string; disabled: boolean}>>([]);
  const [selected, setSelected] = useState("");
  const [open, setOpen] = useState(false);
  const selectedValue = props.value == null ? selected : String(props.value);

  useEffect(() => {
    const select = backing.current;
    if (!select) return;
    function sync() {
      if (!select) return;
      setSelected(select.value);
      setOptions(Array.from(select.options, option => ({
        value: option.value, label: option.label, disabled: option.disabled || !!option.closest("optgroup[disabled]"),
      })));
    }
    const frame = requestAnimationFrame(sync);
    const reset = () => queueMicrotask(sync);
    select.form?.addEventListener("reset", reset);
    return () => { cancelAnimationFrame(frame); select.form?.removeEventListener("reset", reset); };
  }, [children, props.value, props.defaultValue]);

  return <span className={styles.fallback} data-slot="styled-select">
    <Select.Root value={"v" + selectedValue} disabled={props.disabled} open={open} onOpenChange={setOpen}
      onValueChange={encoded => {
        const select = backing.current;
        if (!select) return;
        select.value = encoded.slice(1);
        select.dispatchEvent(new Event("input", { bubbles: true }));
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }}>
      <Select.Trigger id={id || generatedId} ref={trigger} data-slot="styled-select-trigger" className={className}
        style={style} title={props.title} autoFocus={props.autoFocus} tabIndex={props.tabIndex}
        aria-label={props["aria-label"]} aria-labelledby={props["aria-labelledby"]} aria-describedby={props["aria-describedby"]}
        aria-invalid={props["aria-invalid"]} aria-required={props.required}>
        <span>{options.find(option => option.value === selectedValue)?.label}</span><Select.Icon asChild><ChevronDown size={15} /></Select.Icon>
      </Select.Trigger>
      <Select.Portal><Select.Content position="popper" align="start" sideOffset={4} collisionPadding={8} className={styles.content}>
        <Select.Viewport className={styles.viewport}>{options.map(option =>
          <Select.Item className={styles.item} key={option.value} value={"v" + option.value} disabled={option.disabled} textValue={option.label}>
            <Select.ItemText>{option.label}</Select.ItemText><Select.ItemIndicator><Check size={14} /></Select.ItemIndicator>
          </Select.Item>)}</Select.Viewport>
      </Select.Content></Select.Portal>
    </Select.Root>
    <select {...props} ref={backing} hidden tabIndex={-1} autoFocus={false} aria-hidden="true" aria-label={undefined}
      aria-labelledby={undefined} onInvalid={event => {
        onInvalid?.(event);
        if (!event.defaultPrevented) { event.preventDefault(); trigger.current?.focus(); setOpen(true); }
      }} onChange={event => { setSelected(event.currentTarget.value); onChange?.(event); }}>
      {children}
    </select>
  </span>;
}

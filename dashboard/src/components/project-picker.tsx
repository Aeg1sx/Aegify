"use client";

import { useState } from "react";
import { Check, ChevronsUpDown, Folder } from "lucide-react";
import { useI18n } from "@/components/locale-provider";
import { Command, CommandEmpty, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";

export function ProjectPicker({ projects, value, onChange }: {
  projects: Array<{ id: string; name: string }>;
  value: string;
  onChange: (id: string) => void;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const all = t("All projects");
  const label = projects.find(project => project.id === value)?.name || (value || all);
  function select(id: string) {
    setOpen(false);
    onChange(id);
  }
  return <Popover open={open} onOpenChange={setOpen}>
    <PopoverTrigger asChild>
      <button type="button" className="project-scope-trigger" aria-label={t("Project") + ", " + label}>
        <Folder size={15} aria-hidden /><span>{label}</span><ChevronsUpDown size={14} aria-hidden />
      </button>
    </PopoverTrigger>
    <PopoverContent align="start" collisionPadding={12} className="project-scope-options p-0" aria-label={t("Project")}>
      <Command label={t("Search projects")} loop>
        <CommandInput placeholder={t("Search projects")} />
        <CommandList>
          <CommandEmpty>{t("No matching projects")}</CommandEmpty>
          {[{ id: "", name: all }, ...projects].map(project =>
            <CommandItem key={project.id} value={project.id || "__all_projects__"} keywords={[project.name]}
              onSelect={() => select(project.id)}>
              <span className="min-w-0 flex-1 break-words">{project.name}</span>
              {project.id === value && <><Check size={15} aria-hidden /><span className="sr-only">{t("Selected")}</span></>}
            </CommandItem>)}
        </CommandList>
      </Command>
    </PopoverContent>
  </Popover>;
}

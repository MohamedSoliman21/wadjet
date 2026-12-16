import React, { useEffect, useId, useRef, useState } from 'react';
import { Check, ChevronDown, Globe } from 'lucide-react';
import { LOCALE_OPTIONS, type LanguageSetting } from '@/i18n';
import { useI18n } from '@/i18n/I18nContext';

interface LanguageDropdownProps {
  value: LanguageSetting;
  disabled?: boolean;
  onChange: (next: LanguageSetting) => void;
}

interface DropdownOption {
  value: LanguageSetting;
  label: string;
  sublabel?: string;
}

export const LanguageDropdown: React.FC<LanguageDropdownProps> = ({
  value,
  disabled = false,
  onChange,
}) => {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const listboxId = useId();

  const autoOption: DropdownOption = {
    value: 'auto',
    label: t('settings.languageAuto'),
  };

  const options: DropdownOption[] = [
    autoOption,
    ...LOCALE_OPTIONS.map((opt) => ({
      value: opt.code as LanguageSetting,
      label: opt.nativeName,
      sublabel: opt.englishName !== opt.nativeName ? opt.englishName : undefined,
    })),
  ];

  const selected: DropdownOption = options.find((opt) => opt.value === value) ?? autoOption;

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open]);

  const handleSelect = (next: LanguageSetting) => {
    onChange(next);
    setOpen(false);
  };

  return (
    <div ref={containerRef} className="relative min-w-[230px]">
      <button
        type="button"
        id="wadjet-language-select"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        aria-label={t('settings.languageLabel')}
        onClick={() => setOpen((prev) => !prev)}
        className={`flex w-full items-center justify-between gap-2.5 rounded-xl border bg-[#0B1221] px-3.5 py-2.5 text-start text-xs font-medium text-slate-100 shadow-sm transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 disabled:cursor-not-allowed disabled:opacity-50 ${
          open
            ? 'border-emerald-500/60 ring-1 ring-emerald-500/30'
            : 'border-[#26385C] hover:border-emerald-500/40'
        }`}
      >
        <span className="flex min-w-0 items-center gap-2">
          <Globe className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
          <span className="truncate font-semibold text-slate-100">{selected.label}</span>
          {selected.sublabel && (
            <span className="truncate text-[11px] text-slate-400">({selected.sublabel})</span>
          )}
        </span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-slate-400 transition-transform duration-150 ${
            open ? 'rotate-180 text-emerald-400' : ''
          }`}
          aria-hidden="true"
        />
      </button>

      {open && (
        <ul
          id={listboxId}
          role="listbox"
          aria-label={t('settings.languageLabel')}
          className="absolute end-0 z-30 mt-1.5 w-full overflow-hidden rounded-xl border border-[#24375C] bg-[#0E172A] p-1 shadow-2xl shadow-black/60"
        >
          {options.map((opt) => {
            const isSelected = opt.value === value;
            return (
              <li key={opt.value} role="option" aria-selected={isSelected}>
                <button
                  type="button"
                  onClick={() => handleSelect(opt.value)}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-start text-xs transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                    isSelected
                      ? 'bg-emerald-500/15 font-semibold text-emerald-200'
                      : 'text-slate-200 hover:bg-[#162440] hover:text-white'
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-1.5">
                    <span className="truncate">{opt.label}</span>
                    {opt.sublabel && (
                      <span
                        className={`truncate text-[11px] ${
                          isSelected ? 'text-emerald-300/80' : 'text-slate-400'
                        }`}
                      >
                        ({opt.sublabel})
                      </span>
                    )}
                  </span>
                  {isSelected && (
                    <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
};

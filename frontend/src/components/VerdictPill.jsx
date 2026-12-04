import { ShieldAlert, ShieldCheck, ShieldX } from 'lucide-react'

const STYLES = {
  clean: {
    label: 'Clean',
    classes: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    Icon: ShieldCheck,
  },
  suspicious: {
    label: 'Suspicious',
    classes: 'bg-amber-50 text-amber-800 border-amber-200',
    Icon: ShieldAlert,
  },
  blocked: {
    label: 'Blocked',
    classes: 'bg-rose-50 text-rose-700 border-rose-200',
    Icon: ShieldX,
  },
}

export default function VerdictPill({ verdict = 'clean', score = null, size = 'sm' }) {
  const cfg = STYLES[verdict] || STYLES.clean
  const Icon = cfg.Icon
  const pct = typeof score === 'number' ? ` · ${Math.round(score * 100)}%` : ''

  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border font-medium whitespace-nowrap ${
        size === 'md' ? 'px-2.5 py-1 text-xs' : 'px-2 py-0.5 text-[11px]'
      } ${cfg.classes}`}
    >
      <Icon className={size === 'md' ? 'w-3.5 h-3.5' : 'w-3 h-3'} />
      <span>
        {cfg.label}
        {size === 'md' ? pct : ''}
      </span>
    </span>
  )
}

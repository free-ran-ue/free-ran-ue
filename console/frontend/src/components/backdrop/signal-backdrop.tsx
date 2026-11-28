import styles from './signal-backdrop.module.css'

// SignalBackdrop draws the circuit traces and radio arcs from the free-ran-ue key visual as a quiet background layer.
export default function SignalBackdrop({ variant = 'page' }: { variant?: 'page' | 'hero' }) {
  return (
    <div className={`${styles.backdrop} ${styles[variant]}`} aria-hidden="true">
      <svg className={styles.traces} viewBox="0 0 1200 800" preserveAspectRatio="xMaxYMin slice">
        <g fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M1200 90H1010l-30 30H860" />
          <circle cx="852" cy="120" r="5" />
          <path d="M1200 150H1060l-26 26H930" />
          <circle cx="922" cy="176" r="5" />
          <path d="M1200 240H1100l-40 40H990l-20-20H900" />
          <circle cx="892" cy="260" r="5" />
          <path d="M1200 330H1120l-30 30H1020" />
          <circle cx="1012" cy="360" r="5" />
          <path d="M1200 430H1150l-24-24H1050" />
          <circle cx="1042" cy="406" r="5" />
          <path d="M0 560h120l30-30h110" />
          <circle cx="268" cy="530" r="5" />
          <path d="M0 640h70l26 26h120" />
          <circle cx="224" cy="666" r="5" />
          <path d="M0 720h150l40-40h60" />
          <circle cx="258" cy="680" r="5" />
        </g>
      </svg>
      <svg className={styles.arcs} viewBox="0 0 400 400">
        <g fill="none" stroke="currentColor" strokeLinecap="round">
          <circle cx="200" cy="200" r="10" strokeWidth="4" />
          <path d="M160 160a56 56 0 0 1 80 0" strokeWidth="6" />
          <path d="M130 130a100 100 0 0 1 140 0" strokeWidth="6" />
          <path d="M100 100a142 142 0 0 1 200 0" strokeWidth="6" />
          <path d="M70 70a184 184 0 0 1 260 0" strokeWidth="6" />
        </g>
      </svg>
    </div>
  )
}

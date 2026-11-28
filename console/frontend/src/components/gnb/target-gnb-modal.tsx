import { useEffect, useMemo, useState } from 'react'
import Modal from '../modal/modal'
import styles from '../modal/modal.module.css'
import { useGnb } from '../../context/gnbContext'
import type { GnbWithConnection } from '../../context/gnbContext'

type GnbEntry = GnbWithConnection

interface TargetGnbModalProps {
  isOpen: boolean
  onClose: () => void
  title: string
  sourceLabel: string
  targetLabel: string
  submitLabel: string
  submittingLabel: string
  hint: string
  sourceGnb: GnbEntry
  imsi: string
  submitting: boolean
  onSubmit: (target: GnbEntry) => void
}

// xnTargetIssue tells why a gNB cannot be the Xn target (handover target or NRDC secondary) of the source gNB.
export function xnTargetIssue(source: GnbEntry, target: GnbEntry): string | null {
  if (target.status !== 'online') return 'offline'
  if (!source.gnbInfo?.xnInterface?.enable) return 'Xn disabled on this gNB'
  if (!target.gnbInfo?.xnInterface?.enable) return 'Xn disabled'
  return null
}

export default function TargetGnbModal({
  isOpen, onClose, title, sourceLabel, targetLabel, submitLabel, submittingLabel, hint,
  sourceGnb, imsi, submitting, onSubmit
}: TargetGnbModalProps) {
  const { gnbList } = useGnb()

  const candidates = useMemo(() => gnbList
    .filter(gnb => gnb.gnbInfo?.gnbId !== sourceGnb.gnbInfo?.gnbId)
    .map(gnb => ({ gnb, issue: xnTargetIssue(sourceGnb, gnb) })), [gnbList, sourceGnb])

  const [targetId, setTargetId] = useState('')

  useEffect(() => {
    if (!isOpen) return
    const firstValid = candidates.find(candidate => candidate.issue === null)
    setTargetId(firstValid?.gnb.gnbInfo?.gnbId || '')
  }, [isOpen, candidates])

  const target = candidates.find(candidate => candidate.gnb.gnbInfo?.gnbId === targetId && candidate.issue === null)?.gnb

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      onSubmit={() => target && onSubmit(target)}
      submitLabel={submitting ? submittingLabel : submitLabel}
      submitDisabled={!target || submitting}
    >
      <div className={styles.formGroup}>
        <label className={styles.label}>UE</label>
        <div className={styles.value}>{imsi}</div>
      </div>
      <div className={styles.formGroup}>
        <label className={styles.label}>{sourceLabel}</label>
        <div className={styles.value}>
          {sourceGnb.gnbInfo?.gnbName} ({sourceGnb.gnbInfo?.gnbId})
        </div>
      </div>
      <div className={styles.formGroup}>
        <label className={styles.label} htmlFor="target-gnb">{targetLabel}</label>
        {candidates.length === 0 ? (
          <div className={styles.hint}>No other gNB has been added to the console.</div>
        ) : (
          <select
            id="target-gnb"
            className={styles.select}
            value={targetId}
            onChange={e => setTargetId(e.target.value)}
            disabled={submitting}
          >
            {!target && <option value="">Select a {targetLabel}</option>}
            {candidates.map(({ gnb, issue }) => (
              <option key={gnb.gnbInfo?.gnbId} value={gnb.gnbInfo?.gnbId} disabled={issue !== null}>
                {gnb.gnbInfo?.gnbName} ({gnb.gnbInfo?.gnbId}) - {gnb.connection?.ip}:{gnb.connection?.port}
                {issue ? ` [${issue}]` : ''}
              </option>
            ))}
          </select>
        )}
        <div className={styles.hint}>{hint}</div>
      </div>
    </Modal>
  )
}

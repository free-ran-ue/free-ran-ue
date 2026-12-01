import { useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import Modal from '../modal/modal'
import styles from './gnb-modal.module.css'
import { useGnb } from '../../context/gnbContext'
import type { GnbWithConnection } from '../../context/gnbContext'
import { IconArrowRight, IconPhone, IconTower } from '../icons/icons'

type GnbEntry = GnbWithConnection

interface TargetGnbModalProps {
  isOpen: boolean
  onClose: () => void
  title: string
  icon?: ReactNode
  sourceLabel: string
  targetLabel: string
  submitLabel: string
  hint: string
  sourceGnb: GnbEntry
  imsi: string
  submitting: boolean
  onSubmit: (target: GnbEntry) => void
  // interface the procedure runs on: 'xn' (default) needs Xn on both gNBs, 'n2' goes through the AMF
  via?: 'xn' | 'n2'
}

// xnTargetIssue tells why a gNB cannot be the Xn target (handover target or NRDC secondary) of the source gNB.
function xnTargetIssue(source: GnbEntry, target: GnbEntry): string | null {
  if (target.status !== 'online') return 'offline'
  if (!source.gnbInfo?.xnInterface?.enable) return 'Xn disabled on this gNB'
  if (!target.gnbInfo?.xnInterface?.enable) return 'Xn disabled'
  return null
}

// n2TargetIssue tells why a gNB cannot be the N2 handover target of the source gNB. N2 needs no Xn,
// but the target gNB's TAC, which identifies it to the AMF together with its gNB ID.
function n2TargetIssue(_source: GnbEntry, target: GnbEntry): string | null {
  if (target.status !== 'online') return 'offline'
  if (!target.gnbInfo?.tac) return 'TAC unknown'
  return null
}

export default function TargetGnbModal({
  isOpen, onClose, title, icon, sourceLabel, targetLabel, submitLabel, hint,
  sourceGnb, imsi, submitting, onSubmit, via = 'xn'
}: TargetGnbModalProps) {
  const { gnbList } = useGnb()

  const candidates = useMemo(() => {
    const targetIssue = via === 'n2' ? n2TargetIssue : xnTargetIssue
    return gnbList
      .filter(gnb => gnb.gnbInfo?.gnbId !== sourceGnb.gnbInfo?.gnbId)
      .map(gnb => ({ gnb, issue: targetIssue(sourceGnb, gnb) }))
  }, [gnbList, sourceGnb, via])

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
      subtitle={hint}
      icon={icon}
      onSubmit={() => target && onSubmit(target)}
      submitLabel={submitLabel}
      submitDisabled={!target}
      submitting={submitting}
    >
      <div className={styles.route}>
        <div className={styles.routeNode}>
          <span className={styles.routeIcon}><IconPhone size={16} /></span>
          <div>
            <div className={styles.routeLabel}>UE</div>
            <div className="mono">{imsi}</div>
          </div>
        </div>
        <div className={styles.routeNode}>
          <span className={styles.routeIcon}><IconTower size={16} /></span>
          <div>
            <div className={styles.routeLabel}>{sourceLabel}</div>
            <div>{sourceGnb.gnbInfo?.gnbName} <span className={styles.dim}>{sourceGnb.gnbInfo?.gnbId}</span></div>
          </div>
        </div>
        <span className={styles.routeArrow}><IconArrowRight size={16} /></span>
        <div className={`${styles.routeNode} ${target ? styles.routeTarget : ''}`}>
          <span className={styles.routeIcon}><IconTower size={16} /></span>
          <div>
            <div className={styles.routeLabel}>{targetLabel}</div>
            <div>{target ? target.gnbInfo?.gnbName : <span className={styles.dim}>select below</span>}</div>
          </div>
        </div>
      </div>

      <div role="radiogroup" aria-label={targetLabel} className={styles.options}>
        <div className={styles.optionsLabel}>Choose {targetLabel}</div>
        {candidates.length === 0 && (
          <div className={styles.noOption}>No other gNB has been added to the console.</div>
        )}
        {candidates.map(({ gnb, issue }) => {
          const id = gnb.gnbInfo?.gnbId || ''
          const selected = id === targetId && issue === null
          return (
            <label
              key={id}
              className={`${styles.option} ${selected ? styles.optionSelected : ''} ${issue ? styles.optionDisabled : ''}`}
            >
              <input
                type="radio"
                name="target-gnb"
                value={id}
                checked={selected}
                disabled={issue !== null || submitting}
                onChange={() => setTargetId(id)}
              />
              <span className={styles.radio} />
              <span className={styles.optionBody}>
                <span className={styles.optionName}>
                  {gnb.gnbInfo?.gnbName} <span className={styles.dim}>{id}</span>
                </span>
                <span className="mono">
                  {gnb.connection?.ip}:{gnb.connection?.port}
                  {via === 'n2' && gnb.gnbInfo?.tac && <span className={styles.dim}> · TAC {gnb.gnbInfo.tac}</span>}
                </span>
              </span>
              {issue && <span className={styles.issue}>{issue}</span>}
            </label>
          )
        })}
      </div>
    </Modal>
  )
}

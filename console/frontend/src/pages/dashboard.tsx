import type { ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import styles from './dashboard.module.css'
import { useGnb } from '../context/gnbContext'
import { useUe } from '../context/ueContext'
import { EmptyState, PageHeader, Panel, Pill } from '../components/ui/ui'
import Button from '../components/button/button'
import { IconArrowRight, IconLink, IconPhone, IconPlus, IconTower } from '../components/icons/icons'

function StatTile({
  label,
  value,
  total,
  hint,
  icon,
  tone,
  onClick
}: {
  label: string
  value: number
  total?: number
  hint: string
  icon: ReactNode
  tone: 'accent' | 'sand' | 'ok' | 'signal'
  onClick: () => void
}) {
  return (
    <button type="button" className={`${styles.tile} ${styles[tone]}`} onClick={onClick}>
      <div className={styles.tileTop}>
        <span className={styles.tileLabel}>{label}</span>
        <span className={styles.tileIcon}>{icon}</span>
      </div>
      <div className={styles.tileValue}>
        {value}
        {total !== undefined && <span className={styles.tileTotal}>/ {total}</span>}
      </div>
      <div className={styles.tileHint}>
        {hint}
        <IconArrowRight size={14} />
      </div>
    </button>
  )
}

export default function Dashboard() {
  const navigate = useNavigate()
  const { gnbList } = useGnb()
  const { ranUeList, totalRanUes, totalXnUes } = useUe()

  const onlineGnbs = gnbList.filter(gnb => gnb.status === 'online').length
  const dcUes = ranUeList.filter(ue => ue.nrdcIndicator).length

  return (
    <>
      <PageHeader
        eyebrow="Overview"
        title="Dashboard"
        description="A live picture of the gNBs and UEs managed by this console."
      />

      <div className={styles.tiles}>
        <StatTile
          label="gNBs online"
          value={onlineGnbs}
          total={gnbList.length}
          hint="Manage gNBs"
          icon={<IconTower />}
          tone="ok"
          onClick={() => navigate('/gnb')}
        />
        <StatTile
          label="RAN UEs"
          value={totalRanUes}
          hint="View UEs"
          icon={<IconPhone />}
          tone="accent"
          onClick={() => navigate('/ue')}
        />
        <StatTile
          label="Dual connectivity"
          value={dcUes}
          total={totalRanUes}
          hint="UEs with DC active"
          icon={<IconLink />}
          tone="sand"
          onClick={() => navigate('/ue')}
        />
        <StatTile
          label="Xn UEs"
          value={totalXnUes}
          hint="Served over Xn"
          icon={<IconPhone />}
          tone="signal"
          onClick={() => navigate('/ue')}
        />
      </div>

      <Panel
        title="Radio map"
        count={gnbList.length}
        actions={gnbList.length > 0 && (
          <Button variant="ghost" size="sm" onClick={() => navigate('/gnb')}>
            All gNBs <IconArrowRight size={14} />
          </Button>
        )}
      >
        {gnbList.length === 0 ? (
          <EmptyState
            icon={<IconTower size={24} />}
            title="No gNB connected yet"
            description="Add a gNB by its console API address to start triggering handover and dual connectivity."
            action={<Button icon={<IconPlus size={16} />} onClick={() => navigate('/gnb')}>Add gNB</Button>}
          />
        ) : (
          <div className={styles.map}>
            {gnbList.map(gnb => {
              const online = gnb.status === 'online'
              const ranUes = gnb.gnbInfo?.ranUeList || []
              const xnUes = gnb.gnbInfo?.xnUeList || []
              return (
                <button
                  type="button"
                  key={gnb.gnbInfo?.gnbId}
                  className={`${styles.node} ${online ? styles.nodeOnline : styles.nodeOffline}`}
                  onClick={() => navigate(`/gnb/${gnb.gnbInfo?.gnbId}`)}
                >
                  <div className={styles.antenna}>
                    <span className={styles.arc} />
                    <span className={styles.arc} />
                    <span className={styles.arc} />
                    <IconTower size={22} />
                  </div>
                  <div className={styles.nodeName}>{gnb.gnbInfo?.gnbName || gnb.gnbInfo?.gnbId}</div>
                  <div className={styles.nodeAddr}>{gnb.connection?.ip}:{gnb.connection?.port}</div>
                  <div className={styles.ues} aria-label={`${ranUes.length} RAN UEs, ${xnUes.length} Xn UEs`}>
                    {ranUes.map(ue => (
                      <span
                        key={ue.imsi}
                        className={`${styles.ue} ${ue.nrdcIndicator ? styles.ueDc : ''}`}
                        title={`${ue.imsi}${ue.nrdcIndicator ? ' (DC)' : ''}`}
                      />
                    ))}
                    {xnUes.map(ue => (
                      <span key={ue.imsi} className={`${styles.ue} ${styles.ueXn}`} title={`${ue.imsi} (Xn)`} />
                    ))}
                    {ranUes.length + xnUes.length === 0 && <span className={styles.noUe}>no UE</span>}
                  </div>
                  <div className={styles.nodeFoot}>
                    {online ? <Pill tone="ok">Online</Pill> : <Pill tone="danger">Offline</Pill>}
                    {gnb.gnbInfo?.xnInterface?.enable && <Pill tone="accent">Xn</Pill>}
                  </div>
                </button>
              )
            })}
          </div>
        )}
        {gnbList.length > 0 && (
          <div className={styles.legend}>
            <span><i className={styles.ue} /> RAN UE</span>
            <span><i className={`${styles.ue} ${styles.ueDc}`} /> DC active</span>
            <span><i className={`${styles.ue} ${styles.ueXn}`} /> Xn UE</span>
          </div>
        )}
      </Panel>
    </>
  )
}

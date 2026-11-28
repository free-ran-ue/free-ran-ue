import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import styles from './gnb.module.css'
import Button from '../components/button/button'
import AddGnbModal from '../components/gnb/add-gnb-modal'
import { useGnb } from '../context/gnbContext'
import { useNotifications } from '../hooks/useNotifications'
import { useRefreshGnbs } from '../hooks/useGnbApi'
import { EmptyState, PageHeader, Pill, StatusBadge } from '../components/ui/ui'
import { IconArrowRight, IconPlus, IconRefresh, IconTower, IconTrash } from '../components/icons/icons'

export default function Gnb() {
  const [isAddModalOpen, setIsAddModalOpen] = useState(false)
  const { gnbList, removeGnb } = useGnb()
  const { addSuccess } = useNotifications()
  const { refresh, refreshing } = useRefreshGnbs()
  const navigate = useNavigate()

  const handleRefresh = async () => {
    if (await refresh()) addSuccess('gNB updated successfully')
  }

  return (
    <>
      <PageHeader
        eyebrow="Radio access"
        title="gNB"
        description="gNBs registered in this console. Open one to control its UEs."
        actions={
          <>
            <Button
              variant="secondary"
              icon={<IconRefresh size={16} />}
              onClick={handleRefresh}
              loading={refreshing}
              disabled={gnbList.length === 0}
            >
              Refresh
            </Button>
            <Button icon={<IconPlus size={16} />} onClick={() => setIsAddModalOpen(true)}>
              Add gNB
            </Button>
          </>
        }
      />

      {gnbList.length === 0 ? (
        <div className={styles.emptyWrap}>
          <EmptyState
            icon={<IconTower size={24} />}
            title="No gNB yet"
            description="Point the console at a running gNB's API address (IP and port from its config) to register it."
            action={<Button icon={<IconPlus size={16} />} onClick={() => setIsAddModalOpen(true)}>Add gNB</Button>}
          />
        </div>
      ) : (
        <div className={styles.grid}>
          {gnbList.map(gnb => {
            const info = gnb.gnbInfo
            const ranUes = info?.ranUeList || []
            const dcUes = ranUes.filter(ue => ue.nrdcIndicator).length
            const online = gnb.status === 'online'
            return (
              <article key={info?.gnbId} className={`${styles.card} ${online ? '' : styles.cardOffline}`}>
                <div className={styles.cardHead}>
                  <span className={styles.cardIcon}><IconTower size={20} /></span>
                  <div className={styles.cardTitle}>
                    <h3>{info?.gnbName || 'Unnamed gNB'}</h3>
                    <span className="mono">{info?.gnbId}</span>
                  </div>
                  <StatusBadge online={online} />
                </div>

                <dl className={styles.meta}>
                  <div>
                    <dt>Address</dt>
                    <dd className="mono">{gnb.connection?.ip}:{gnb.connection?.port}</dd>
                  </div>
                  <div>
                    <dt>PLMN</dt>
                    <dd className="mono">{info?.plmnId || '—'}</dd>
                  </div>
                </dl>

                <div className={styles.counts}>
                  <div>
                    <strong>{ranUes.length}</strong>
                    <span>RAN UE</span>
                  </div>
                  <div>
                    <strong className={dcUes > 0 ? styles.sand : ''}>{dcUes}</strong>
                    <span>DC active</span>
                  </div>
                  <div>
                    <strong>{info?.xnUeList?.length || 0}</strong>
                    <span>Xn UE</span>
                  </div>
                </div>

                <div className={styles.cardFoot}>
                  {info?.xnInterface?.enable
                    ? <Pill tone="accent" title={`Xn listen ${info.xnInterface.listenIp}:${info.xnInterface.listenPort}`}>Xn enabled</Pill>
                    : <Pill>Xn disabled</Pill>}
                  <div className={styles.cardActions}>
                    <Button
                      variant="danger"
                      size="sm"
                      icon={<IconTrash size={15} />}
                      ariaLabel={`Remove ${info?.gnbName}`}
                      title="Remove from console"
                      onClick={() => removeGnb(info?.gnbId || '')}
                    />
                    <Button variant="secondary" size="sm" onClick={() => navigate(`/gnb/${info?.gnbId}`)}>
                      Open <IconArrowRight size={14} />
                    </Button>
                  </div>
                </div>
              </article>
            )
          })}

          <button type="button" className={styles.addCard} onClick={() => setIsAddModalOpen(true)}>
            <span><IconPlus size={20} /></span>
            Add another gNB
          </button>
        </div>
      )}

      <AddGnbModal isOpen={isAddModalOpen} onClose={() => setIsAddModalOpen(false)} />
    </>
  )
}

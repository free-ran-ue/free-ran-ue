import { useState } from 'react'
import { Link, useParams, useNavigate } from 'react-router-dom'
import styles from './gnb-info.module.css'
import table from '../components/ui/table.module.css'
import { useGnb } from '../context/gnbContext'
import type { GnbWithConnection } from '../context/gnbContext'
import Button from '../components/button/button'
import Switch from '../components/switch/switch'
import TargetGnbModal from '../components/gnb/target-gnb-modal'
import { gnbApi } from '../apiCfg'
import { useNotifications } from '../hooks/useNotifications'
import { authOptions, useApiErrorHandler, useRefreshGnbs } from '../hooks/useGnbApi'
import { EmptyState, KeyValue, PageHeader, Panel, Pill, StatusBadge } from '../components/ui/ui'
import {
  IconArrowLeft, IconHandover, IconLink, IconPhone, IconRefresh, IconTower
} from '../components/icons/icons'

export default function GnbInfo() {
  const { gnbId } = useParams()
  const navigate = useNavigate()
  const { gnbList, updateUeNrdcIndicator } = useGnb()
  const { addSuccess } = useNotifications()
  const handleApiError = useApiErrorHandler()
  const { refresh, refreshing } = useRefreshGnbs()

  const gnb = gnbList.find(gnb => gnb.gnbInfo?.gnbId === gnbId)
  const [handoverImsi, setHandoverImsi] = useState<string | null>(null)
  const [handoverVia, setHandoverVia] = useState<'xn' | 'n2'>('xn')
  const [handoverSubmitting, setHandoverSubmitting] = useState(false)
  const [nrdcImsi, setNrdcImsi] = useState<string | null>(null)
  const [nrdcSubmitting, setNrdcSubmitting] = useState(false)
  const [deactivatingImsi, setDeactivatingImsi] = useState<string | null>(null)

  // getXnDialTarget returns the Xn listen address of the target gNB, which the source gNB dials.
  const getXnDialTarget = async (target: GnbWithConnection) => {
    const response = await gnbApi.apiConsoleGnbXnPost({
      ip: target.connection?.ip || '',
      port: target.connection?.port || 0
    }, authOptions())
    const xn = response.data.xnInterface
    if (!xn?.enable || !xn.listenIp || !xn.listenPort) {
      throw new Error(`Xn interface is not enabled on gNB ${target.gnbInfo?.gnbName}`)
    }
    return { xnDialIp: xn.listenIp, xnDialPort: xn.listenPort }
  }

  const openHandover = (imsi: string, via: 'xn' | 'n2') => {
    refresh()
    setHandoverVia(via)
    setHandoverImsi(imsi)
  }

  // sendHandover triggers the handover on the source gNB: over Xn with the target gNB's Xn listen address,
  // or over N2 with the target gNB's ID and TAC, through the AMF
  const sendHandover = async (source: GnbWithConnection, imsi: string, target: GnbWithConnection, via: 'xn' | 'n2') => {
    const sourceApi = { ip: source.connection?.ip || '', port: source.connection?.port || 0, imsi: imsi }
    if (via === 'n2') {
      return gnbApi.apiConsoleGnbUeHandoverN2Post({
        ...sourceApi,
        targetGnbId: target.gnbInfo?.gnbId || '',
        targetTac: target.gnbInfo?.tac || ''
      }, authOptions())
    }
    const xnDialTarget = await getXnDialTarget(target)
    return gnbApi.apiConsoleGnbUeHandoverTargetPost({ ...sourceApi, ...xnDialTarget }, authOptions())
  }

  const handleHandover = async (source: GnbWithConnection, imsi: string, target: GnbWithConnection, via: 'xn' | 'n2') => {
    setHandoverSubmitting(true)
    try {
      const response = await sendHandover(source, imsi, target, via)

      addSuccess(response.data.message || `UE ${imsi} handed over to ${target.gnbInfo?.gnbName}`)
      setHandoverImsi(null)
    } catch (error: any) {
      handleApiError(error, error.message || `Failed to hand over UE ${imsi}`)
    } finally {
      setHandoverSubmitting(false)
      refresh()
    }
  }

  // NRDC on: the secondary gNB chosen in the modal is passed as the Xn dial target
  const handleNrdcActivate = async (source: GnbWithConnection, imsi: string, secondary: GnbWithConnection) => {
    setNrdcSubmitting(true)
    try {
      const xnDialTarget = await getXnDialTarget(secondary)
      const response = await gnbApi.apiConsoleGnbUeNrdcTargetPost({
        ip: source.connection?.ip || '',
        port: source.connection?.port || 0,
        imsi: imsi,
        ...xnDialTarget
      }, authOptions())

      updateUeNrdcIndicator(source.gnbInfo?.gnbId || '', imsi, true)
      addSuccess(response.data.message || `UE ${imsi} DC activated with ${secondary.gnbInfo?.gnbName}`)
      setNrdcImsi(null)
    } catch (error: any) {
      handleApiError(error, error.message || `Failed to activate DC of UE ${imsi}`)
    } finally {
      setNrdcSubmitting(false)
      refresh()
    }
  }

  // NRDC off: the source gNB releases the secondary gNB bound to the UE, no target is needed
  const handleNrdcDeactivate = async (source: GnbWithConnection, imsi: string) => {
    setDeactivatingImsi(imsi)
    try {
      const response = await gnbApi.apiConsoleGnbUeNrdcPost({
        ip: source.connection?.ip || '',
        port: source.connection?.port || 0,
        imsi: imsi
      }, authOptions())

      updateUeNrdcIndicator(source.gnbInfo?.gnbId || '', imsi, false)
      addSuccess(response.data.message || `UE ${imsi} DC deactivated`)
    } catch (error: any) {
      handleApiError(error, `Failed to deactivate DC of UE ${imsi}`)
    } finally {
      setDeactivatingImsi(null)
      refresh()
    }
  }

  const openNrdc = (imsi: string) => {
    refresh()
    setNrdcImsi(imsi)
  }

  if (!gnb) {
    return (
      <>
        <PageHeader eyebrow={<Link to="/gnb">gNB</Link>} title="gNB not found" />
        <Panel>
          <EmptyState
            icon={<IconTower size={24} />}
            title={`No gNB with ID ${gnbId}`}
            description="It may have been removed from this console, or the console was signed out."
            action={<Button variant="secondary" icon={<IconArrowLeft size={16} />} onClick={() => navigate('/gnb')}>Back to gNB list</Button>}
          />
        </Panel>
      </>
    )
  }

  const info = gnb.gnbInfo
  const ranUes = info?.ranUeList || []
  const xnUes = info?.xnUeList || []
  const xn = info?.xnInterface

  return (
    <>
      <TargetGnbModal
        isOpen={handoverImsi !== null}
        onClose={() => { if (!handoverSubmitting) setHandoverImsi(null) }}
        title={handoverVia === 'n2' ? 'N2 Handover' : 'Xn Handover'}
        icon={<IconHandover size={20} />}
        sourceLabel="Source gNB"
        targetLabel="Target gNB"
        submitLabel="Handover"
        hint={handoverVia === 'n2'
          ? 'Any online gNB can be selected, it is identified to the AMF by its gNB ID and TAC. The target gNB may be served by another AMF. The UE must be in single connection.'
          : 'Any online gNB with Xn enabled can be selected. The UE must be in single connection.'}
        sourceGnb={gnb}
        imsi={handoverImsi || ''}
        submitting={handoverSubmitting}
        via={handoverVia}
        onSubmit={target => handleHandover(gnb, handoverImsi!, target, handoverVia)}
      />
      <TargetGnbModal
        isOpen={nrdcImsi !== null}
        onClose={() => { if (!nrdcSubmitting) setNrdcImsi(null) }}
        title="Dual Connectivity"
        icon={<IconLink size={20} />}
        sourceLabel="Master gNB"
        targetLabel="Secondary gNB"
        submitLabel="Activate DC"
        hint="Any online gNB with Xn enabled can be selected as the secondary gNB."
        sourceGnb={gnb}
        imsi={nrdcImsi || ''}
        submitting={nrdcSubmitting}
        onSubmit={secondary => handleNrdcActivate(gnb, nrdcImsi!, secondary)}
      />

      <PageHeader
        eyebrow={<><Link to="/gnb">gNB</Link><span>/</span><span>{info?.gnbId}</span></>}
        title={<>{info?.gnbName}<StatusBadge online={gnb.status === 'online'} /></>}
        description={<span className="mono">{gnb.connection?.ip}:{gnb.connection?.port}</span>}
        actions={
          <>
            <Button variant="ghost" icon={<IconArrowLeft size={16} />} onClick={() => navigate('/gnb')}>
              Back
            </Button>
            <Button variant="secondary" icon={<IconRefresh size={16} />} onClick={refresh} loading={refreshing}>
              Refresh
            </Button>
          </>
        }
      />

      <div className={styles.facts}>
        <KeyValue label="gNB ID">{info?.gnbId || '—'}</KeyValue>
        <KeyValue label="PLMN ID / TAC">
          {info?.plmnId || '—'} <span className={styles.sep}>·</span> TAC {info?.tac || 'N/A'}
        </KeyValue>
        <KeyValue label="S-NSSAI">
          SST {info?.snssai?.sst || 'N/A'} <span className={styles.sep}>·</span> SD {info?.snssai?.sd || 'N/A'}
        </KeyValue>
        <KeyValue label="Xn interface">
          {xn?.enable
            ? <>{xn.listenIp}:{xn.listenPort} <Pill tone="accent">enabled</Pill></>
            : <Pill>disabled</Pill>}
        </KeyValue>
      </div>

      <div className={styles.stack}>
        <Panel title="RAN UEs" count={ranUes.length} flush>
          {ranUes.length === 0 ? (
            <EmptyState icon={<IconPhone size={22} />} title="No UE attached" description="UEs registered through this gNB will appear here." />
          ) : (
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>UE (IMSI)</th>
                    <th>Dual connectivity</th>
                    <th className={table.right}>Handover</th>
                  </tr>
                </thead>
                <tbody>
                  {ranUes.map((ue, index) => {
                    const dc = ue.nrdcIndicator || false
                    return (
                      <tr key={ue.imsi}>
                        <td className={table.index}>{String(index + 1).padStart(2, '0')}</td>
                        <td>
                          <span className={table.imsi}>
                            <span className={`${table.imsiIcon} ${dc ? table.imsiIconDc : ''}`}><IconPhone size={14} /></span>
                            {ue.imsi}
                          </span>
                        </td>
                        <td>
                          <Switch
                            checked={dc}
                            label={deactivatingImsi === ue.imsi ? 'Releasing…' : dc ? 'On' : 'Off'}
                            disabled={deactivatingImsi === ue.imsi}
                            title={dc ? 'Release the secondary gNB' : 'Pick a secondary gNB to activate DC'}
                            onChange={() => {
                              if (dc) {
                                handleNrdcDeactivate(gnb, ue.imsi!)
                              } else {
                                openNrdc(ue.imsi!)
                              }
                            }}
                          />
                        </td>
                        <td className={table.right}>
                          <span className={styles.handoverActions}>
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<IconHandover size={15} />}
                              disabled={dc}
                              title={dc ? 'Only single connection UE can be handed over, turn off DC first' : 'Hand over this UE to another gNB over Xn'}
                              onClick={() => openHandover(ue.imsi!, 'xn')}
                            >
                              Xn
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<IconHandover size={15} />}
                              disabled={dc}
                              title={dc ? 'Only single connection UE can be handed over, turn off DC first' : 'Hand over this UE to another gNB over N2, through the AMF'}
                              onClick={() => openHandover(ue.imsi!, 'n2')}
                            >
                              N2
                            </Button>
                          </span>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Xn UEs" count={xnUes.length} flush>
          {xnUes.length === 0 ? (
            <EmptyState icon={<IconLink size={22} />} title="No Xn UE" description="UEs served by this gNB as a DC secondary appear here." />
          ) : (
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>UE (IMSI)</th>
                  </tr>
                </thead>
                <tbody>
                  {xnUes.map((ue, index) => (
                    <tr key={ue.imsi}>
                      <td className={table.index}>{String(index + 1).padStart(2, '0')}</td>
                      <td>
                        <span className={table.imsi}>
                          <span className={`${table.imsiIcon} ${table.imsiIconXn}`}><IconPhone size={14} /></span>
                          {ue.imsi}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>
    </>
  )
}

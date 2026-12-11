import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import styles from './ue.module.css'
import table from '../components/ui/table.module.css'
import { useUe } from '../context/ueContext'
import { EmptyState, PageHeader, Panel, Pill, TextInput } from '../components/ui/ui'
import { IconArrowRight, IconLink, IconPhone, IconSearch } from '../components/icons/icons'

export default function Ue() {
  const navigate = useNavigate()
  const { ranUeList, xnUeList } = useUe()
  const [query, setQuery] = useState('')

  const q = query.trim().toLowerCase()
  const match = (ue: { imsi: string; gnbName: string; gnbId: string }) =>
    !q || ue.imsi.toLowerCase().includes(q) || ue.gnbName.toLowerCase().includes(q) || ue.gnbId.toLowerCase().includes(q)

  const ranRows = ranUeList.filter(match)
  const xnRows = xnUeList.filter(match)

  const gnbLink = (gnbId: string, gnbName: string) => (
    <button type="button" className={table.link} onClick={() => navigate(`/gnb/${gnbId}`)}>
      {gnbName || gnbId}
      <IconArrowRight size={13} />
    </button>
  )

  return (
    <>
      <PageHeader
        eyebrow="User equipment"
        title="UE"
        description="Every UE seen across the registered gNBs. Open its gNB to trigger handover or DC."
        actions={
          <div className={styles.search}>
            <IconSearch size={16} />
            <TextInput
              type="search"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Filter by IMSI or gNB"
              aria-label="Filter UEs"
            />
          </div>
        }
      />

      <div className={styles.stack}>
        <Panel title="RAN UEs" count={ranRows.length} flush>
          {ranRows.length === 0 ? (
            <EmptyState
              icon={<IconPhone size={22} />}
              title={q ? 'No matching RAN UE' : 'No RAN UE'}
              description={q ? `Nothing matches "${query}".` : 'Add a gNB with attached UEs to see them here.'}
            />
          ) : (
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>UE (IMSI)</th>
                    <th>Serving gNB</th>
                    <th>Dual connectivity</th>
                  </tr>
                </thead>
                <tbody>
                  {ranRows.map((ue, index) => (
                    <tr key={`${ue.gnbId}-${ue.imsi}`}>
                      <td className={table.index}>{String(index + 1).padStart(2, '0')}</td>
                      <td>
                        <span className={table.imsi}>
                          <span className={`${table.imsiIcon} ${ue.nrdcIndicator ? table.imsiIconDc : ''}`}>
                            <IconPhone size={14} />
                          </span>
                          {ue.imsi}
                        </span>
                      </td>
                      <td>{gnbLink(ue.gnbId, ue.gnbName)}</td>
                      <td>{ue.nrdcIndicator ? <Pill tone="sand">Enabled</Pill> : <Pill>Disabled</Pill>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Xn UEs" count={xnRows.length} flush>
          {xnRows.length === 0 ? (
            <EmptyState
              icon={<IconLink size={22} />}
              title={q ? 'No matching Xn UE' : 'No Xn UE'}
              description={q ? `Nothing matches "${query}".` : 'UEs served by a secondary gNB over Xn appear here.'}
            />
          ) : (
            <div className={table.wrap}>
              <table className={table.table}>
                <thead>
                  <tr>
                    <th>#</th>
                    <th>UE (IMSI)</th>
                    <th>Secondary gNB</th>
                  </tr>
                </thead>
                <tbody>
                  {xnRows.map((ue, index) => (
                    <tr key={`${ue.gnbId}-${ue.imsi}`}>
                      <td className={table.index}>{String(index + 1).padStart(2, '0')}</td>
                      <td>
                        <span className={table.imsi}>
                          <span className={`${table.imsiIcon} ${table.imsiIconXn}`}><IconPhone size={14} /></span>
                          {ue.imsi}
                        </span>
                      </td>
                      <td>{gnbLink(ue.gnbId, ue.gnbName)}</td>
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

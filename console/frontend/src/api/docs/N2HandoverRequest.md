# N2HandoverRequest


## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**ip** | **string** | Source gNB API IP | [default to undefined]
**port** | **number** | Source gNB API port | [default to undefined]
**imsi** | **string** |  | [default to undefined]
**targetGnbId** | **string** | Target gNB ID, 3 or 4 bytes of hex | [default to undefined]
**targetTac** | **string** | TAC of the target gNB, 3 bytes of hex | [default to undefined]

## Example

```typescript
import { N2HandoverRequest } from './api';

const instance: N2HandoverRequest = {
    ip,
    port,
    imsi,
    targetGnbId,
    targetTac,
};
```

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)

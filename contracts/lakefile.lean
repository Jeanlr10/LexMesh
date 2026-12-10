import Lake
open Lake DSL

package lexmesh_contracts where
  version := v!"0.1.0"

@[default_target]
lean_lib LexMesh where
  roots := #[`LexMesh.StandardLoan, `LexMesh.EquityWaterfall, `LexMesh.SpendVoucher]

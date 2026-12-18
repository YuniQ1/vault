// Linkee Vault Web 管理中心（M0 空壳；M4 实现登录/元数据/审计/设备）。
export default function App() {
  return (
    <main style={{ fontFamily: 'system-ui, sans-serif', padding: 24 }}>
      <h1>Linkee Vault</h1>
      <p>M0 骨架：Web 管理中心将在此提供变更记录、设备撤销与审计查询。</p>
      <p>安全边界：Web 只解密元数据，不展示密码明文（spec D-8）。</p>
    </main>
  );
}

package catalog;
import org.springframework.stereotype.Service;
@Service
class CatalogService {
    private final CatalogDao dao;
    CatalogService(CatalogDao dao) { this.dao = dao; }
    public void lookup(String sort) throws Exception {
        dao.fetch(sort);
    }
}
